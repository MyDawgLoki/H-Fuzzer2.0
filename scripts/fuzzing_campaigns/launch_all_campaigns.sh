#!/bin/bash
# Launch all 7 fuzzing campaigns in parallel using tmux

set -e

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$FUZZ_DIR"

echo "=========================================="
echo "iOS 27.0.1 SPTM/TXM Fuzzing Campaign"
echo "Launching 7 parallel campaigns..."
echo "=========================================="

# Create tmux session
SESSION="fuzzing_campaigns"
tmux new-session -d -s $SESSION -x 220 -y 60

# Campaign 1: TXM Code-Signing (HIGHEST PRIORITY)
echo "[1/7] Launching TXM Code-Signing fuzzing..."
tmux new-window -t $SESSION -n "txm"
tmux send-keys -t $SESSION:txm \
  'echo "TXM Code-Signing Fuzzing (89 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/txm_codesign_seeds -o /tmp/txm_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@' Enter

# Campaign 2: SPTM Domain Dispatch
echo "[2/7] Launching Domain Dispatch fuzzing..."
tmux new-window -t $SESSION -n "domain"
tmux send-keys -t $SESSION:domain \
  'echo "Domain Dispatch Fuzzing (46 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/domain_dispatch_seeds -o /tmp/domain_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@' Enter

# Campaign 3: Hibernation Memory
echo "[3/7] Launching Hibernation Memory fuzzing..."
tmux new-window -t $SESSION -n "hib"
tmux send-keys -t $SESSION:hib \
  'echo "Hibernation Memory Fuzzing (70 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/hibernation_seeds -o /tmp/hib_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x1b7ac' Enter

# Campaign 4: MTE Tag Validation
echo "[4/7] Launching MTE Tag Validation fuzzing..."
tmux new-window -t $SESSION -n "mte"
tmux send-keys -t $SESSION:mte \
  'echo "MTE Tag Validation Fuzzing (65 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/mte_tag_seeds -o /tmp/mte_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028' Enter

# Campaign 5: MIE Region Integrity
echo "[5/7] Launching MIE Region Integrity fuzzing..."
tmux new-window -t $SESSION -n "mie"
tmux send-keys -t $SESSION:mie \
  'echo "MIE Region Integrity Fuzzing (64 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/mie_region_seeds -o /tmp/mie_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@' Enter

# Campaign 6: Tag Permissions
echo "[6/7] Launching Tag Permissions fuzzing..."
tmux new-window -t $SESSION -n "perm"
tmux send-keys -t $SESSION:perm \
  'echo "Tag Permissions Fuzzing (35 seeds, 600s timeout)"; afl-fuzz -U -m none -i scripts/sptm/mie_tag_perm_seeds -o /tmp/perm_out -V 600 -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028' Enter

# Campaign 7: IPC/Mach Registry
echo "[7/7] Launching IPC/Mach Registry fuzzing..."
tmux new-window -t $SESSION -n "ipc"
tmux send-keys -t $SESSION:ipc \
  'echo "IPC/Mach Registry Fuzzing (71 seeds, 1200s timeout)"; afl-fuzz -U -m none -i scripts/kernelcache/ipc_registry_seeds -o /tmp/ipc_out -V 1200 -- python3 scripts/kernelcache/kernel_fuzz_afl.py kernelcache.bin @@' Enter

echo ""
echo "=========================================="
echo "All 7 campaigns launched!"
echo "=========================================="
echo ""
echo "Active campaigns:"
echo "  1. TXM Code-Signing (89 seeds) - CRITICAL"
echo "  2. Domain Dispatch (46 seeds) - CRITICAL"
echo "  3. Hibernation Memory (70 seeds) - CRITICAL"
echo "  4. MTE Tags (65 seeds) - HIGH"
echo "  5. MIE Regions (64 seeds) - HIGH"
echo "  6. Tag Permissions (35 seeds) - HIGH"
echo "  7. IPC/Mach Registry (71 seeds) - HIGH"
echo ""
echo "Total: 847 seeds across 7 attack surfaces"
echo ""
echo "Commands:"
echo "  - tmux list-windows -t $SESSION      (list all windows)"
echo "  - tmux attach -t $SESSION             (attach to session)"
echo "  - Ctrl+B then 0-6                     (switch windows in tmux)"
echo "  - Ctrl+C in each window               (stop individual campaigns)"
echo "  - tmux kill-session -t $SESSION       (kill all campaigns)"
echo ""
echo "Monitor crashes in /tmp/*/crashes/ directories"
echo ""
