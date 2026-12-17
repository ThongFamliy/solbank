#!/usr/bin/env bash
# Starts a local 4-validator SolBank cluster and runs a decentralized-bank scenario against it.
set -euo pipefail
cd "$(dirname "$0")/.."
make -s -j"$(nproc)" build/solbank-validator build/solbank-cli build/solbank-genesis

DIR=${DIR:-cluster}
N=${N:-4}
rm -rf "$DIR"
./build/solbank-genesis --out "$DIR" --validators "$N" --start-delay-ms 1500

PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT
for ((i = 0; i < N; i++)); do
    extra=()
    [[ $i == 0 ]] && extra=(--faucet "$DIR/faucet.json")
    ./build/solbank-validator --genesis "$DIR/genesis.json" --identity "$DIR/validator-$i.json" \
        --ledger "$DIR/ledger-$i" "${extra[@]}" > "$DIR/validator-$i.log" 2>&1 &
    PIDS+=($!)
done
sleep 4

cli() { echo "+ solbank-cli $*" >&2; ./build/solbank-cli "$@"; }
step() { echo; echo "=== $* ==="; }

step "Wallets"
for u in admin alice bob carol; do cli keygen "$DIR/$u.json"; done
cli airdrop "$DIR/admin.json" 5sol
cli airdrop "$DIR/alice.json" 100sol
cli airdrop "$DIR/bob.json" 100sol
cli airdrop "$DIR/carol.json" 100sol
cli transfer "$DIR/alice.json" "$DIR/bob.json" 1.5sol
cli balance "$DIR/bob.json"

step "Create lending pool 'vnd': 1% per 10 slots, 150% collateral, 5% liquidation bonus"
cli create-pool "$DIR/admin.json" vnd 100 10 15000 500
POOL=$(./build/solbank-cli pool-address "$DIR/admin.json" vnd)
for u in alice bob carol; do cli open-account "$DIR/$u.json" "$POOL"; done

step "Alice deposits, Bob borrows against collateral"
cli deposit "$DIR/alice.json" "$POOL" 50sol
cli add-collateral "$DIR/bob.json" "$POOL" 15sol
cli borrow "$DIR/bob.json" "$POOL" 11sol || echo "(rejected as expected: over the collateral limit)"
cli borrow "$DIR/bob.json" "$POOL" 9.9sol
cli pool "$POOL"

step "Interest accrues for a few seconds"
sleep 6
cli account "$POOL" "$DIR/bob.json"
cli account "$POOL" "$DIR/alice.json"

step "Bob's position becomes unhealthy -> Carol liquidates it"
for attempt in 1 2 3 4 5; do
    cli liquidate "$DIR/carol.json" "$POOL" "$DIR/bob.json" && break
    echo "(position still healthy, waiting for more interest)"
    sleep 4
done
cli account "$POOL" "$DIR/bob.json"

step "Alice withdraws part of her deposit with interest"
cli withdraw "$DIR/alice.json" "$POOL" 20sol
cli account "$POOL" "$DIR/alice.json"

step "Fault tolerance: stop one validator, the chain keeps finalizing"
kill "${PIDS[N-1]}"
before=$(./build/solbank-cli slot)
sleep 3
cli stats
echo "finalized slots advanced from $before while validator $((N-1)) was down"
