# 三種保護模式與學習政策

## 核心原則

只有能完整解析的 TLS ClientHello（以及未來正確解析的 QUIC Initial）才進入
TLS 分流。明確的非 TLS 流量直接穿透。解析失敗的疑似 TLS 與非 TLS 分開處理，
避免攻擊者破壞幾個封包位元就觸發「非 TLS」放行。

指紋只能代表「某次測量過的 TLS stack 特徵」，不能證明 App Bundle ID。App 可
調整 Apple TLS 參數，第三方也能模仿 Safari；因此不以「不像 Apple」推定為安全。

## 模式表

| 流量／事件 | 嚴格 Strict | 一般 Balanced | 相容 Compatibility |
| --- | --- | --- | --- |
| 明確非 TLS | 穿透 | 穿透 | 穿透 |
| 指紋庫已確認的第三方 TLS | 穿透 | 穿透 | 穿透 |
| 可安全自攔截的漏洞 Apple TLS | MITM＋嚴格上游驗證 | 同左 | 同左 |
| Apple pinning／不支援的 TLS | **阻斷** | 穿透，標示未保護 | 穿透，標示未保護 |
| mTLS／channel binding | **阻斷；目前需手動例外** | 目標是穿透並標示；目前需手動例外 | 同一般 |
| 未知 TLS 指紋 | **阻斷** | 強憑證 alert 後學習穿透；TLS 1.2 另做被動檢查 | 同一般 |
| malformed／無法完整解析的疑似 TLS | 阻斷 | 預設阻斷，可另行開啟穿透 | 同一般 |
| 已確認第三方 QUIC | 穿透（需先完成 QUIC Initial 解析） | 同左 | 同左 |
| Apple／未知 QUIC | **阻斷** | **阻斷，促使退回 TCP** | 穿透，標示未保護 |
| DTLS／即時媒體握手 | **阻斷** | 穿透，標示未保護，避免破壞通話 | 穿透，標示未保護 |
| 上游 DNS／TCP／TLS 驗證失敗 | **阻斷** | **阻斷** | **阻斷** |
| STARTTLS 升級 | 目標是阻斷；尚未實作狀態追蹤 | 依不支援 TLS 政策；尚未實作 | 穿透；尚未實作 |

「只觀察、不攔截」是獨立開關，不是第四種保護模式。開啟後 TLS、QUIC/DTLS 與
未知 TCP 全部只穿透，不攔截也不阻斷，**完全沒有 CVE 緩解效果**，適合先蒐集數天
的流量樣本。

## 指紋庫

核心支援精確 JA4 規則，每筆必須包含：

- JA4；
- `AppleSystem` 或 `KnownThirdParty` 分類；
- 函式庫名稱；
- 實測的 iOS／函式庫版本。

目前不內建未經實測的規則。應分別在每台目標 iOS 版本收集 URLSession、
WKWebView、Network.framework、OpenSSL、Flutter、Cronet、Go、Rustls 等測試 App
的 ClientHello。uTLS 偽裝、extension permutation、ALPN 與自訂 cipher 都要列入
誤判測試。

## 學習規則

1. 只有「上游已完整驗證＋手機側明確憑證錯誤 alert」能觸發學習。
2. 上游驗證失敗永不學習、永不建立穿透例外。
3. EOF、RST、timeout 與一般握手錯誤不是學習訊號；未來可為弱訊號另外加連續
   失敗次數門檻，但不與強憑證 alert 混用。
4. key 使用 **SNI＋JA4**，不是只有網域。沒有 SNI 時才退回目的 host。
5. 已確認第三方 TLS 可直接穿透；一般／相容模式的未知拒絕可學習為未保護穿透。
   嚴格模式必須由管理者明確開啟拒絕後穿透。
6. 當次中止的 handshake 不重放，等待 App 重試。
7. 曾成功 MITM 的 key 永不被後續失敗自動降級為穿透。
8. 學習紀錄預設 **7 天**過期；iOS 版本字串改變時清空學習與成功 MITM 紀錄。
9. 自簽 NAS、企業內部 CA 與已知 mTLS 服務使用手動例外，不自動信任。

## TLS 1.2 被動檢查（已實作）與 QUIC 的後續檢查

TLS 1.2 的伺服器 Certificate 訊息為明文。目前 manual、學習後拒絕與不支援 TLS
的 passthrough 路徑會暫存 ServerHello／Certificate；確認協商 TLS 1.2 且整條鏈
每張憑證都通過 DER 解析後，才釋放給 App。Malformed leaf 會在送達客户端前被
阻斷，mTLS 不需終止客户端私鑰握手。

未學習、未被手動例外排除的 TLS 流量，TLS 1.2 與 TLS 1.3 都先自我攔截：先以
Rustls／WebPKI 完成上游驗證，再對客户端出示畸形葉憑證＋原站真實鏈。客户端接受
就完成 MITM 轉發；客户端拒絕時，Strict 阻斷，Balanced／相容模式只記下 SNI＋
JA4，等下次重試才走未保護的 passthrough。在這種已授權的 passthrough 路徑：
TLS 1.2 可被動檢查明文 Certificate 結構；TLS 1.3 憑證已加密，只能標為未保護。
被動檢查不等於完整 SecTrust／WebPKI 的 hostname、trust、revocation 或 CT
驗證；它是結構檢查，用來阻擋此 CVE 的畸形鏈，不取代客户端自身的正確驗證。

無法只由 ClientHello 判定客户端是否已修補。Balanced 使用「上游驗證成功＋客户端
明確拒絕 malformed leaf」作為後續穿透訊號，TLS 1.2 再套用上述被動檢查。

QUIC Initial 可依 RFC 9001 的公開參數被動解開並提取 ClientHello，但未實作前，
本專案不會宣稱能區分 Apple／第三方 QUIC，也不會以 UDP/443 的 JA4 做自動放行。

## UDP 逐封包分類

每個 UDP datagram 在進入 NAT session 前都獨立檢查，不把第一包的結果永久套用
到整個 5-tuple：

- 不是 QUIC Long Header Initial 候選、也不是 epoch 0 DTLS ClientHello 的封包，
  以有界 NAT session 穿透。WireGuard、KCP、STUN、RTP、遊戲與隨機二進制不必
  逐一建立協議名單。
- QUIC 檢查 Long Header 高位與 v1／v2／`ff000001`–`ff000022` 版本；已知
  版本不額外要求 Fixed bit 或 Initial type。未知版本需至少 1200 bytes 才採
  保守候選。
- DTLS 直接比對 `16 FE FF 00 00` 或 `16 FE FD 00 00`；後續才做握手類型與
  指紋解析。
- 命中候選後，在尚未完成解密／指紋辨識前，Strict 阻斷整個候選 5-tuple。
  Balanced 阻斷 QUIC 以促使 TCP fallback，但 DTLS 為避免破壞即時通話而穿透並
  標示未保護；Compatibility 兩者皆穿透。即使同一 flow 先前是 STUN/RTP，之後
  出現 DTLS ClientHello 也仍會逐包重新判定。
- 被阻斷的候選 flow 下游回覆也會被阻斷，避免只擋 Client → Server 方向。
- 為降低影響，`NEPacketTunnelNetworkSettings` 另外排除 RFC1918、CGNAT、loopback、
  link-local、ULA 與 multicast；LAN 與 Xcode device communication 走實體介面，
  全部屬於未保護例外。在 iOS 27.3.1 vPhone VM 上，`includeAllNetworks` 與
  `enforceRoutes` 會造成 NECP 丟包，TCP 完全進不了 utun，所以目前兩者都關閉，
  由 explicit default route 提供 full-tunnel；APNs／電信服務的排除旗標在
  `includeAllNetworks` 關閉時不生效，系統 scoped 流量也不保證被攔到。需要同時
  使用既有 WireGuard／Tailscale 時，應改用 remote gateway，而非宣稱兩個
  full-tunnel VPN 可共存。
- IPv4／IPv6 分片會先在最多 32 flows、2 MiB、5 秒的 bounded reassembler 中
  重組；重疊、衝突、超限與過期分片丟棄。IPv6 hop-by-hop、routing、destination
  options 與 AH 前的 fragment header 也會處理，仍須實機驗證。
- 私有封裝內層 TLS、VPN 啟動前已建立的 QUIC、以及未落入 default route／被系統
  scoped 的流量不在這套逐包規則的保護範圍內。
