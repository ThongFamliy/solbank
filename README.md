# SolBank

Blockchain kiểu Solana viết bằng **C++17 / C11 / x86-64 assembly**, dành cho **ngân hàng phi tập trung** (gửi tiền có lãi, vay thế chấp, thanh lý).
Đây là bản MVP lấy cảm hứng từ kiến trúc của [solana-labs/solana](https://github.com/solana-labs/solana), không phải bản port 1:1. Chưa được audit, **không dùng cho tiền thật**.

## Kiến trúc

| Tầng | Ngôn ngữ | Nội dung |
|---|---|---|
| Crypto | C | SHA-256, SHA-512, Ed25519 (RFC 8032, field radix 2^51), `getrandom` |
| Tăng tốc | x86-64 ASM (`.S`) | SHA-256 compression + vòng băm Proof of History; tự fallback sang C (`NO_ASM=1`) |
| Lõi | C++ | Account model, transaction/message kiểu Solana legacy, PoH, Bank (runtime song song), block/vote, genesis |
| Đồng thuận | C++ | Leader schedule theo stake, fork choice theo stake vote, lockout, finality khi >2/3 stake, repair, ledger trên đĩa |
| Mạng | C++ | TCP gossip (transaction/block/vote/repair), JSON-RPC HTTP |
| Ứng dụng | C++ | `solbank-genesis`, `solbank-validator`, `solbank-cli` |

Tương ứng với Solana:

- **Transaction**: chữ ký Ed25519 + message (header, account keys theo thứ tự `writable signers → readonly signers → writable → readonly`, recent blockhash, compiled instructions). Keypair file tương thích Solana CLI (JSON 64 byte), địa chỉ Base58, PDA (`find_program_address`).
- **Runtime (Bank)**: phí theo chữ ký, chống replay (status cache), hết hạn blockhash (150), kiểm tra quyền ghi/chủ sở hữu/bảo toàn lamports, chạy song song các transaction không xung đột tài khoản (kiểu Sealevel), bank hash = H(parent, accounts merkle root, last entry hash, ...).
- **PoH**: chuỗi SHA-256 tuần tự, entry trộn merkle root chữ ký giao dịch, xác minh song song theo entry.
- **Consensus**: mỗi slot 1 leader (chọn theo stake), validator replay + vote cho fork nặng nhất; slot được *finalized* khi >2/3 stake vote cho nó hoặc hậu duệ.

## Chương trình ngân hàng phi tập trung (`bank_program_id`)

Pool cho vay thế chấp vượt mức (PDA `["pool", admin, name]`), tài khoản khách hàng PDA `["customer", pool, owner]`:

| Lệnh | Ý nghĩa |
|---|---|
| `InitPool` | tạo pool: lãi suất (bps/kỳ), số slot/kỳ, tỷ lệ thế chấp, thưởng thanh lý |
| `InitCustomer` | mở tài khoản khách hàng |
| `Deposit` / `Withdraw` | gửi/rút; người gửi nhận *shares*, lãi vay làm tăng giá share |
| `AddCollateral` / `RemoveCollateral` | nộp/rút tài sản thế chấp (không được rút nếu khoản vay mất an toàn) |
| `Borrow` / `Repay` | vay tối đa `collateral / collateral_ratio`; nợ tăng theo borrow index |
| `Liquidate` | bất kỳ ai trả nợ thay vị thế không an toàn và nhận thế chấp + thưởng |

## Build & test

Yêu cầu: Linux, g++ ≥ 9 (C++17), make. Không cần thư viện ngoài.

```bash
make -j            # build/solbank-{validator,cli,genesis,tests,bench}
make test          # 19 test: vector crypto, C vs ASM, runtime, ngân hàng, PoH, cụm 4 validator
make bench
make NO_ASM=1 BUILD=build-noasm   # build không dùng assembly
```

## Chạy cụm local

```bash
./scripts/demo.sh   # 4 validator + kịch bản ngân hàng đầy đủ (gửi, vay, lãi, thanh lý, tắt 1 node)
```

Hoặc thủ công:

```bash
./build/solbank-genesis --out cluster --validators 4
for i in 0 1 2 3; do
  ./build/solbank-validator --genesis cluster/genesis.json --identity cluster/validator-$i.json \
      --ledger cluster/ledger-$i $( [ $i = 0 ] && echo --faucet cluster/faucet.json ) &
done
C=./build/solbank-cli          # mặc định RPC 127.0.0.1:8899, đổi bằng --url host:port
$C keygen alice.json && $C airdrop alice.json 10sol
$C create-pool alice.json vnd 100 10 15000 500
POOL=$($C pool-address alice.json vnd)
$C open-account alice.json $POOL && $C deposit alice.json $POOL 5sol
$C pool $POOL ; $C account $POOL alice.json ; $C stats
```

JSON-RPC: `getHealth, getVersion, getSlot, getFinalizedSlot, getGenesisHash, getLatestBlockhash, getBalance, getAccountInfo, getTransactionCount, sendTransaction (hex), requestAirdrop, getSignatureStatus, getBlock, getClusterNodes, getLeaderSchedule, getStats, getPool, getCustomer`. Tham số `{"commitment":"finalized"}` để đọc trạng thái đã chốt.

## Benchmark (máy build, 1 lần chạy)

| | |
|---|---|
| PoH SHA-256 | ~3.5–4.5 M hash/s (ASM ≈ C trên CPU không có SHA-NI) |
| Ed25519 sign / verify | ~7 500 / ~5 500 op/s mỗi lõi |
| Bank: chuyển khoản (verify + execute, mọi lõi) | ~6 000 tx/s |

## Giới hạn (khác Solana)

- Không có: BPF/SBF smart contract tùy ý (chỉ chương trình native System + Bank), Turbine, QUIC/TPU, stake/vote program on-chain, rent, snapshot, epoch.
- Đồng thuận đơn giản hóa (lockout cố định, không slashing); mạng TCP tin cậy giữa các validator đã biết trong genesis.
- Crypto tự viết, mới được đối chiếu vector RFC 8032 và 1000 mẫu ngẫu nhiên với OpenSSL — cần audit trước khi dùng thật.
