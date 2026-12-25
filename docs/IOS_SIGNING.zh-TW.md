# iOS 簽章與 Apple Developer Portal 設定

## Bundle IDs

請使用兩個獨立的 Explicit App ID：

| Target | Bundle ID |
| --- | --- |
| BoringSuccessVPN 主 App | `org.hujk.goodboringvpn` |
| PacketTunnel 擴充套件 | `org.hujk.goodboringvpn.PacketTunnel` |

主 App 與擴充套件都要啟用 **Network Extensions**，並在 Xcode 中勾選
**Packet Tunnel**。這會產生：

```xml
<key>com.apple.developer.networking.networkextension</key>
<array>
    <string>packet-tunnel-provider</string>
</array>
```

本專案不使用 `NEVPNManager` 的 Personal VPN 功能，因此不需要
`com.apple.developer.networking.vpn.api` / Personal VPN capability。

## 建議：Xcode 自動簽章

1. 開啟 `ios/BoringSuccessVPN.xcodeproj`。
2. 在 Xcode 登入自己的 Apple Developer 帳號。
3. 分別選取 `BoringSuccessVPN` 與 `PacketTunnel` targets。
4. 在 **Signing & Capabilities** 選取自己的 Team，啟用
   **Automatically manage signing**。
5. 確認兩個 target 都有 **Network Extensions → Packet Tunnel**。
6. 使用實機部署；Network Extension 功能需要在實機上測試。

Xcode 自動簽章通常會自動建立／更新 App IDs 與 development provisioning
profiles，並啟用 App ID 的 Network Extensions capability。

## 手動在 Developer Portal 設定

如果不用自動簽章，請由具有 Account Holder 或 Admin 權限的帳號：

1. 開啟 **Certificates, Identifiers & Profiles → Identifiers**。
2. 為上述兩個 Bundle ID 分別註冊 **App IDs → App → Explicit Bundle ID**。
3. 在兩個 App ID 的 Capabilities 中啟用 **Network Extensions**。
4. 到 **Profiles** 建立／重新產生包含對應 App ID、development certificate
   與測試裝置的 iOS Development provisioning profiles。
5. 在 Xcode 關閉自動簽章並為各 target 選取正確的 profile。

修改既有 App ID capability 後，舊 provisioning profile 會失效，必須重新產生。
目前專案沒有使用 App Groups、iCloud、Push Notifications 或 MDM，不必為此
預覽版額外開啟這些 capabilities。

## 檢查

```sh
plutil -lint \
  ios/BoringSuccessVPN/BoringSuccessVPN.entitlements \
  ios/PacketTunnel/PacketTunnel.entitlements
```

擴充套件現在會啟動 Rust packet engine；成功簽章、安裝或顯示 VPN 圖示仍不
代表保護功能已通過實機驗證。
