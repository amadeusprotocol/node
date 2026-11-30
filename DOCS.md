# The AMA Protocol

A Privacy Layer 1 for Agentics /w MatMul-based Useful Proof of Work

## Protocol Parameters

| Parameter | Value |
|-----------|-------|
| Block Time | 500ms |
| Epoch | 100,000 blocks |
| Max Cap | 1 billion AMA |
| UPoW | MatMul |
| Signature | BLS12-381 |
| Contracts | RISC-V (RV64IM) |
| Proofs | Sorted Merkle Tree |
| Serializer | VecPak |

## Resources

| Resource | Link |
|----------|------|
| Website | https://ama.one |
| Trading | https://amahub.ama.one |
| Pitchdeck | https://pitchdeck.ama.one |
| GitHub | https://github.com/amadeusprotocol |
| Discord | https://discord.gg/Cus2RwrhXB |
| Twitter / X | https://x.com/ama_protocol |
| Explorer | https://explorer.ama.one |
| Community Explorer | https://ama-explorer.ddns.net |
| Wallet Web | https://wallet.ama.one |
| Wallet Extension | https://chromewebstore.google.com/detail/amadeus-wallet/gigmkdnbhopbandngplohmilogilbkjn |

## Frontend/Backend Integration

### Wallet Connect
- [Integration Guide](https://docs.ama.one/wallet/creating-a-wallet/chrome-extension-wallet/10.-integration-guide)

### Submitting transactions
`submit_and_wait` gives up after about 6 seconds and then replies HTTP 200 with `"error": "timeout"` and the tx `hash`. A timeout does not mean the transaction failed: it may still be pending, or already executed (with `?finalized=true` the receipt can be in the reply). Look the hash up with `/api/chain/tx/<hash>` before sending again: resending builds a new transaction and can pay twice.

### SDKs
- [TypeScript SDK](https://github.com/amadeusprotocol/amadeus-typescript-sdk)
- [Wallet API Samples](https://github.com/amadeusprotocol/amadeus-wallet-extension-react-demo)

## RISC-V Contracts
| Resource | Link |
|----------|------|
| Getting Started | https://github.com/amadeusprotocol/node/blob/main/contract_samples/GETTINGSTARTED.md |
| Local Testing | https://github.com/amadeusprotocol/node/blob/main/contract_samples/README.md |
| Rust SDK | https://github.com/amadeusprotocol/node/tree/main/contract_samples/riscv |

## MCP and Agents
- [AIChain MCP](https://github.com/amadeusprotocol/aichain)

## Node
| Resource | Link |
|----------|------|
| Running a Node | https://docs.ama.one/validator/running-a-node |
| Solving MatMul | https://docs.ama.one/validator/building-your-score |
| GitHub | https://github.com/amadeusprotocol/node |

## Networks

### Testnet
| Resource | Endpoint |
|----------|----------|
| Explorer | https://testnet.explorer.ama.one |
| Community Explorer | https://testnet-ama.ddns.net |
| RPC | https://testnet-rpc.ama.one |
| Direct Nodes | testnet.ama.one |

### Mainnet
| Resource | Endpoint |
|----------|----------|
| Explorer | https://explorer.ama.one |
| Community Explorer | https://ama-explorer.ddns.net |
| RPC | https://mainnet-rpc.ama.one |
| Direct Nodes | nodes.amadeus.bot |
