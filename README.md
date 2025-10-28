# Private Gas Cap · Zama FHEVM

**Protect business logic with a secret gas threshold.** This dApp demonstrates how to gate on-chain actions by comparing the transaction's `gasleft()` **privately** against an **encrypted** cap. Users can pre-check eligibility and decrypt the verdict locally; only if the precheck is OK does the owner issue a signed **Pass** (EIP‑712) that authorizes the guarded action. The secret cap value itself is never revealed on-chain.

## ✨ Features

* **Encrypted gas cap** — Admin stores the gas threshold as an `euint32`. The value is invisible; only a handle is public.
* **Private precheck** — Users call `precheckGas()`; the contract emits an **encrypted verdict** `(gasleft ≤ cap)` and the user decrypts it locally (Relayer SDK `userDecrypt`).
* **Guarded execution** — Actual effect requires an **owner‑signed Pass** (EIP‑712). The owner issues a Pass only when the precheck returns OK, thus enforcing policy without revealing the cap.
* **No FHE branching leaks** — We avoid plain branching on ciphertext. The encrypted verdict is only used off‑chain to decide whether to issue the Pass.
* **Developer shortcuts** — Plain setter `setCapPlain(uint32)` for rapid testing; optional `makeCapPublic()` for demos.

---

## 🧱 Smart Contract Overview

Contract: `PrivateGasCap.sol`

* `setCapEncrypted(externalEuint32 capExt, bytes proof)` — Store the secret cap encrypted (production path).
* `setCapPlain(uint32)` — Dev‑only plain setter.
* `getCapHandle()` — Returns the bytes32 handle of the encrypted cap.
* `makeCapPublic()` — Mark the cap ciphertext publicly decryptable (demo/audit only).
* `precheckGas() → ebool` — Emits `GasPrechecked(caller, verdictHandle, snapshotGasLeft)`. Users decrypt `verdictHandle` via `userDecrypt`.
* `guardedExecute(uint256 deadline, uint8 v, bytes32 r, bytes32 s)` — Checks an **owner** EIP‑712 signature (the **Pass**) over `(contractAddr, caller, nonce, deadline)` and emits `GuardedExecuted` if valid. Uses per‑address nonces to prevent replay.

**Library usage:**

* Official Zama FHE Solidity: `import { FHE, ebool, euint32, externalEuint32 } from "@fhevm/solidity/lib/FHE.sol"`
* Network config: `import { SepoliaConfig } from "@fhevm/solidity/config/ZamaConfig.sol"`

---

## 🖥️ Frontend

Single‑file HTML located at **`frontend/public/index.html`** 

* **Wallet connect** (Ethers v6)
* **Relayer SDK 0.2.0** for `userDecrypt`
* **Private precheck** UI: runs `precheckGas()` and decrypts verdict (OK / OVER CAP)
* **Admin (dev)**: `Install Dev Cap` → calls `setCapPlain`
* **Pass (owner)**: issue EIP‑712 Pass (sign typed data) for a caller and deadline, then **Execute** via `guardedExecute()`

---

## ⚙️ Installation & Run

> Requires Node 18+, a browser wallet (MetaMask), and access to Zama test relayer.

```bash
# 1) Install deps (if you use a bundler project; not needed for the static HTML demo)
npm i

# 2) Serve the static frontend (any static server). Examples:
# Using npm's http-server
npx http-server ./frontend/public -p 8080
# or with vite (optional)
npx vite --root frontend/public --port 5173 --strictPort

# 3) Open in browser
http://localhost:8080/   # or the vite URL
```

**Important:** the HTML includes the headers required for Relayer WASM workers:
`Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`. When hosting, make sure your server sends these (the static file sets them via meta tags for modern browsers).

---

## 🔑 How to Use (Quick Walkthrough)

1. **Connect wallet** (`Link Wallet`). Ensure **Sepolia**. Owner is shown in the header.
2. **(Optional/dev) Set cap** — owner enters a `uint32` value and clicks **Install Dev Cap**.
3. **Private precheck** — click **Run Encrypted Precheck**.

   * The page will show `gasleft()` snapshot and decrypt the verdict:

     * `OK ✅` → You can request a Pass from the owner.
     * `OVER CAP ❌` → Lower gas consumption or ask owner to raise cap (in prod: encrypted setter).
4. **Issue Pass** (owner) — set a `deadline` (Unix seconds) and click **Issue Pass to Me** or **Copy Signature JSON** to share with a user.
5. **Execute** — paste the `{ v, r, s, deadline }` JSON and press **guardedExecute()**. Success prints “Guarded action executed ✓”.

---


## 📦 Project Structure

```
frontend/
  public/
    index.html   # entry point for the dApp UI (was gascap.html)
contracts/
  PrivateGasCap.sol
hardhat.config.ts | .js
scripts/
```


## 📄 License

MIT — see `LICENSE`.
