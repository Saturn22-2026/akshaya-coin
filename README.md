# Akshaya Coin

A local chain you can run and check on your own computer. It is not Bitcoin, and it has no public network.

The supply is 8,888,888 coins. Blocks are 12 seconds apart and start at 4 coins. The reward halves after every 10% of the supply. Mining stops at 8,088,888 coins. Mining stays on each device at the easy target. A block is kept when it has the most proof of work. A send can name another rail, such as `bitcoin:` or `iban:`; only the Akshaya rail moves coins on this chain. A guard scores peers that send broken messages and refuses a peer after repeated failures.

Each saved block is signed with ML-DSA-65. Anyone can check the chain with the public files alone.

```powershell
python akshaya.py verify
python akshaya.py schedule
python akshaya.py mine
python akshaya.py node
```

`node` listens on port 18777 and sends the public blocks to computers that connect. Another computer, or the Android app, downloads that same chain with `python akshaya.py follow HOST` and becomes a secondary node. A secondary node can share its receive address, restore a wallet from its recovery code, and send a payment to the primary node. The primary node checks the payment and mines it into the next block. Coins from mining can be sent after 100 more blocks. A block is stored only after its ML-DSA-65 signature checks. Only the published signing key can add blocks.

There is no gas. A payment from the app has a fee of 0. Mining on the phone does not use the internet. Sentinel mode carries the public chain and any saved payments over a local link, or as one file you can move by nearby share, Bluetooth, or a copy. The published chain grows when that file reaches the computer with the signing key.

```powershell
python akshaya.py sentinel
python akshaya.py sentinel export sentinel.bundle
python akshaya.py sentinel import sentinel.bundle
```

Copy the `.blk` files, the `.sig` files, and `dilithium.pub`, then run `verify`. The spending key and `dilithium.sk` are not part of that check.

Install the signature library with `python -m pip install -r requirements.txt`.

The same program runs on Windows and Android. Chain rules, ML-DSA-65 signatures, and the public `verify` command are the same on both. A Windows wallet file is sealed to that Windows user and cannot be copied onto a phone. An Android wallet stays inside the app's private files.

On Windows:

```powershell
python akshaya.py verify
```

On Android, download the app and open the file. It is built for arm64 phones. Android asks you to allow installation of this file.

https://github.com/Saturn22-2026/akshaya-coin/releases/download/v1.1.0/Akshaya.apk

The app checks the published record, shows the supply schedule, and can mine a separate chain whose keys stay in the app's private files. You can also build it with JDK 17:

```powershell
$env:JAVA_HOME = "C:\Users\Navesh\.jdks\jbr-17.0.14"
android\gradlew.bat assembleDebug
```

The installable file is `android\app\build\outputs\apk\debug\app-debug.apk`.

Termux can still run the same Python files:

```bash
pkg install python
python -m pip install -r requirements.txt
python akshaya.py verify
```
