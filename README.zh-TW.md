# macOS 上的後量子 SSH

有些 Mac 的 SSH 用戶端，即使連線兩端都支援混合式後量子金鑰交換，仍會優先選擇傳統 ECDH。本專案提供一個 macOS Shell 腳本，檢查 Apple 內建的 SSH 用戶端，並在需要時調整目前使用者的 `~/.ssh/config`，讓支援的 ML-KEM 或 SNTRUP 搭配 X25519 優先協商。較舊的伺服器仍可退回 OpenSSH 的傳統演算法。

此設定只影響發起 SSH 連線的 Mac 與目前使用者，不會修改遠端伺服器設定。

## 安裝與套用

請在發起 SSH 連線的 Mac 上，以平常使用 SSH 的帳號執行；用戶端設定請勿使用 `sudo`。腳本使用 macOS 隨附的工具。

```sh
git clone https://github.com/unstatusthequo/macos-ssh-pq.git
cd macos-ssh-pq
./macos-ssh-pq.sh --preview
./macos-ssh-pq.sh --apply
```

`--preview` 會驗證預計變更，但不會安裝；`--apply` 會套用設定。若所需演算法順序已生效，且腳本管理區塊不存在或內容已是最新，腳本不會修改檔案。

需要修改時，腳本會備份既有設定，並在使用者 SSH 設定中加入標記清楚的 `Host *` 區塊，接著以 Apple 的 `ssh -G` 驗證實際生效的偏好。設定只對之後建立的新連線生效。若偵測到可能被這項變更覆寫的自訂系統金鑰交換政策，腳本會停止。

當用戶端支援且政策允許這兩種演算法時，管理區塊會使用：

```sshconfig
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

`^` 代表把列出的演算法移到 OpenSSH 預設清單前方；其餘預設演算法仍保留，因此較舊的伺服器仍可協商傳統演算法。腳本會依目前用戶端支援與既有政策選擇可用的混合式演算法。

更新先前安裝的版本：

```sh
git pull --ff-only
./macos-ssh-pq.sh --apply
```

## 驗證 SSH 連線

將 `my-server` 換成 SSH 主機名稱或別名；該主機的 host key 必須已在本機信任。測試會建立新的握手，並回報雙方實際協商的演算法：

```sh
./macos-ssh-pq.sh --test-ssh my-server
```

若看到類似以下結果，即表示該連線成功使用混合式金鑰交換：

```text
SSH my-server negotiated hybrid mlkem768x25519-sha256.
```

其他檢查方式：

```sh
# 離線檢查一般目的地的用戶端偏好
./macos-ssh-pq.sh --check

# 檢查本機 SSH 伺服器（sshd）設定的金鑰交換演算法
./macos-ssh-pq.sh --check-sshd
```

檢查失敗時，腳本會回傳非零結束狀態。檢查本機 `sshd` 設定可能需要 `sudo`。

若要查看 OpenSSH 自己輸出的協商訊息，將 `yourserver` 換成連線目的地：

```sh
ssh -v yourserver true 2>&1 | grep "kex: algorithm"
```

如果 SSH 重用了既有連線，請在主機名稱前加上 `-S none`，強制進行新的握手：

```sh
ssh -v -S none yourserver true 2>&1 | grep "kex: algorithm"
```

## 檢查 TLS 端點（選用）

TLS 檢查需要支援 `X25519MLKEM768` 的 OpenSSL 3.5 或更新版本。可透過 Homebrew 安裝：

```sh
brew install openssl@3
```

執行檢查時，腳本會在 TLS 1.3 握手中驗證伺服器憑證與主機名稱：

```sh
./macos-ssh-pq.sh --test-tls example.com
```

預設會連至 `example.com:443`。若要檢查代理伺服器後方的來源端點，可另外指定地址與連接埠；DNS 名稱仍會用於 SNI 與憑證主機名稱驗證：

```sh
./macos-ssh-pq.sh --test-tls example.com 192.0.2.10:443
```

## 還原設定

```sh
./macos-ssh-pq.sh --undo
```

`--undo` 只會移除本腳本管理的偏好設定，不會刪除其他 SSH 設定。既有設定的備份位於：

```text
~/Library/Application Support/macos-ssh-pq/backups/
```

若要改用其他系統層級的金鑰交換政策，請先執行 `--undo`。

## 參考來源

本腳本自動化了 Cyris 在 Sudolabs 撰寫的 [Your Mac Is Quietly Turning Off Post-Quantum SSH. Here's the One-Line Fix.](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix) 中介紹的 macOS SSH 用戶端修正方式。
