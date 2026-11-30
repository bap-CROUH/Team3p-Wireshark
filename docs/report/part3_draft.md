# Part 3: Traceroute — UDP Probes vs. ICMP Probes *(27 điểm + Chủ trì QA & Đóng gói ZIP 10 điểm)*

- **Phụ trách:** Thành viên 3 (`part3-traceroute`)
- **File capture tham chiếu:** `Package/traceroute.pcapng`
- **File log console:** `docs/console_logs/part3_traceroute.txt`
- **Thư mục ảnh minh chứng:** `docs/screenshots/part3/`
- **Mục tiêu thực nghiệm:** Dò đường tới `8.8.8.8` bằng hai phương pháp trong cùng một phiên bắt gói: **Step 1 — UDP Probes** (`traceroute -n -p 53 8.8.8.8`) và **Step 2 — ICMP Echo Probes** (`sudo traceroute -n -I 8.8.8.8` / `tracert -d 8.8.8.8`), giải mã gói copy bên trong `ICMP Time Exceeded`, kiểm chứng hop `* * *` và đối chiếu cách router/firewall xử lý hai loại probe.

---

> [!CAUTION]
> ## ⚠️ LƯU Ý BẮT BUỘC TRƯỚC KHI ĐIỀN
> 1. **Môi trường chạy Step 1 (Bắt buộc WSL / Linux / macOS):** Lệnh `tracert` trên Windows **không có tùy chọn `-p`** và không bao giờ gửi UDP probes. Phải chạy Step 1 (`traceroute -n -p 53 8.8.8.8`) trên **WSL (Ubuntu) / Linux / macOS**. Step 2 chạy bằng `sudo traceroute -n -I 8.8.8.8` (Linux/WSL), `traceroute -n -I 8.8.8.8` (macOS), hoặc `tracert -d 8.8.8.8` (Windows).
> 2. **Thêm `-n` (Linux/macOS/WSL) hoặc `-d` (Windows):** Tắt reverse-DNS lookup để tránh hàng chục gói truy vấn `PTR` làm rác file bắt gói.
> 3. **Ghi rõ OS & Câu lệnh chính xác:** Đề bài chấm riêng mục khai báo **tên hệ điều hành** và **câu lệnh đầy đủ** đã dùng cho cả Step 1 và Step 2.
> 4. **Lưu ý WSL 2:** Nếu chạy từ WSL 2 (hoặc máy ảo), **hop 1** thường là **virtual gateway** của máy host Windows (cần lưu ý khi nhận xét Hop 1 ở Exp. 11).
> 5. **Bắt buộc có ảnh bằng chứng cho hop `* * *`:** Ở Exp. 11, **bắt buộc phải chụp ảnh** gói `ICMP Destination Unreachable` tìm thấy (khoanh đỏ `Type`, `Code`, `Source IP`, `copied probe ports`); **hoặc ngay cả khi filter ra `0` gói**, vẫn **bắt buộc chụp ảnh màn hình Wireshark** đang đặt filter `icmp.type == 3` (hoặc filter theo port probe hop `* * *`) cho thấy danh sách rỗng (`0` gói khớp).
> 6. **Khóa cứng `Package/traceroute.pcapng` trước khi ghi số `No.`:** Chạy xong cả Step 1 & Step 2 mới dừng Wireshark, lưu thành `Package/traceroute.pcapng` và **khóa cứng**. Tuyệt đối không dùng *Export Specified Packets* cắt lọc lại sau khi đã ghi `No.`.
> 7. **Quy tắc ảnh chụp (0 điểm nếu thiếu):** Mọi ảnh chụp đưa vào báo cáo **bắt buộc phải khoanh đỏ / mũi tên / highlight** trực tiếp vào trường dữ liệu trả lời câu hỏi. Ảnh trơn không đánh dấu không được tính điểm bằng chứng.

---

## 1. Khai Báo Môi Trường OS, Câu Lệnh Chính Xác & Console Output

### 1.1. Bảng khai báo Môi trường OS & Câu lệnh chính xác đã dùng

| Bước thực nghiệm | Phương pháp Probe | Hệ điều hành (OS) & Phiên bản | Câu lệnh chính xác đã chạy | Thời điểm / Khoảng Packet `No.` trong `traceroute.pcapng` |
| :--- | :--- | :--- | :--- | :---: |
| **Step 1** | **UDP Probes** (base port `53`) | `[VD: Ubuntu 22.04 LTS trên WSL 2 / Linux / macOS ...]` | `traceroute -n -p 53 8.8.8.8` | `No. [...] – [...]` |
| **Step 2** | **ICMP Echo Probes** | `[VD: Ubuntu 22.04 LTS trên WSL 2 / Windows 11 ...]` | `[VD: sudo traceroute -n -I 8.8.8.8 hoặc tracert -d 8.8.8.8]` | `No. [...] – [...]` |

### 1.2. Full Console Output của Step 1 và Step 2

> **Hướng dẫn:** Dán **nguyên văn 100%** toàn bộ output terminal của cả Step 1 và Step 2 (đồng thời lưu bản gốc vào `docs/console_logs/part3_traceroute.txt`).

```text
# === STEP 1: UDP PROBES ===
# OS: [...]
# Command: traceroute -n -p 53 8.8.8.8
[... dán toàn bộ output của Step 1 tại đây ...]
```

```text
# === STEP 2: ICMP ECHO PROBES ===
# OS: [...]
# Command: [...]
[... dán toàn bộ output của Step 2 tại đây ...]
```

---

## 2. Experiment 10 — UDP Probes (Step 1) *(6 điểm)*

*Display Filter gợi ý:* `ip.dst == 8.8.8.8 && udp`, `dns`

### 2.1. Câu 10.1 — Bảng 6 gói UDP Probe đầu tiên, Quy luật Port & Đối chiếu `man traceroute`

- **Tóm tắt câu hỏi:** Các probe dùng giao thức giao vận nào? Với **6 probe đầu tiên**, ghi rõ `TTL`, `Source Port`, `Destination Port` và `UDP Payload Length`. Bạn nhận xét gì về `Source Port` và `Destination Port`? Đọc mô tả của cờ `-p` trong `man traceroute` trên đúng OS đã chạy: hành vi thực tế có khớp mô tả đó không?
- **Packet `No.` tham chiếu:** 6 probe đầu tiên ở các gói `No. [...], [...], [...], [...], [...], [...]`
- **Ảnh minh chứng:**
  `![Exp 10.1 - First 6 UDP Probes & Ports/TTL](../screenshots/part3/exp10_1_first6_probes.png)`
  > **`[Khoanh đỏ trên ảnh: Bảng 6 gói UDP probe đầu tiên kèm giá trị TTL (Time to Live), Source Port, Destination Port và Length]`**
- **Bảng 6 gói UDP Probe đầu tiên của Experiment 10 (Bảng bắt buộc):**

| Probe # | Packet `No.` | `IP TTL` | `Source Port` | `Destination Port` | `UDP Payload Len` (bytes) | Ghi chú (`UDP Total Len` = Payload + 8B) |
| :-: | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | `[...]` | `1` | `[...]` | `[...]` | `[...]` | `[...]` |
| **2** | `[...]` | `1` | `[...]` | `[...]` | `[...]` | `[...]` |
| **3** | `[...]` | `1` | `[...]` | `[...]` | `[...]` | `[...]` |
| **4** | `[...]` | `2` | `[...]` | `[...]` | `[...]` | `[...]` |
| **5** | `[...]` | `2` | `[...]` | `[...]` | `[...]` | `[...]` |
| **6** | `[...]` | `2` | `[...]` | `[...]` | `[...]` | `[...]` |

- **Khung trả lời:**
  - **Giao thức giao vận:** Các gói probe sử dụng giao thức **UDP** (*User Datagram Protocol*).
  - **Nhận xét quy luật `Source Port` và `Destination Port`:**
    - `Source Port`: `[Cố định / Tăng dần / Khác nhau theo từng probe? Ghi rõ giá trị quan sát được]`.
    - `Destination Port`: `[Ghi rõ quy luật thực tế — VD trên Linux traceroute 2.1.x: bắt đầu từ giá trị -p (53) ở probe 1 rồi tăng dần +1 cho mỗi probe kế tiếp: 53, 54, 55, 56, 57, 58...; hoặc nếu OS khác giữ cố định 53 thì ghi đúng thực tế]`.
  - **Đối chiếu `man traceroute` mục `-p` trên OS thực nghiệm:**
    - Trích dẫn ngắn mô tả `-p` trong `man traceroute` trên máy chạy (`[dán 2–3 dòng trích từ man traceroute]`).
    - **Kết luận đối chiếu:** Hành vi quan sát được trong Wireshark **[khớp hoàn toàn / khác ở điểm ...]** với mô tả của `man traceroute` *(VD trên Linux: `man traceroute` ghi với UDP, `-p port` đặt **base destination port** mà giá trị mặc định sẽ tăng lên 1 sau mỗi probe; trên macOS `-p` đặt base port nhưng hành vi có thể khác tùy cờ)*.

---

### 2.2. Câu 10.2 — Host Source IP, Số Probe trên mỗi TTL & Cửa sổ gửi song song trước Reply đầu tiên

- **Tóm tắt câu hỏi:** Địa chỉ IP nguồn của máy host là gì? Có bao nhiêu probe được gửi cho mỗi giá trị `TTL`? Có tổng cộng bao nhiêu probe đã được gửi đi trước khi gói reply đầu tiên quay về, và giá trị `TTL` của probe cuối cùng được gửi trước gói reply đầu tiên đó là bao nhiêu?
- **Packet `No.` tham chiếu:** Từ Probe #1 `No. [...]` đến Reply đầu tiên `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 10.2 - Probes Sent Before First ICMP Reply](../screenshots/part3/exp10_2_probes_before_reply.png)`
  > **`[Khoanh đỏ trên ảnh: Nguồn IP của host, toàn bộ các UDP probe gửi đi trước gói ICMP reply đầu tiên (đếm số lượng) và giá trị TTL của probe cuối cùng trước reply đó]`**
- **Khung trả lời:**
  - **Host Source IP:** `[...]` *(VD: IP nội bộ `192.168.x.x` hoặc IP `172.x.x.x` của WSL 2)*.
  - **Số probe trên mỗi `TTL`:** **`[3]` probes** cho mỗi giá trị `TTL`.
  - **Số probe gửi đi trước gói reply đầu tiên:** Trước khi gói ICMP reply đầu tiên (`No. [...]`) quay về, `traceroute` đã gửi đi tổng cộng **`[...]` probes** *(do cơ chế gửi song song nhiều probe cùng lúc theo tham số `Nqueries` — mặc định 16 trên Linux `traceroute`, không đợi từng gói một)*.
  - **`TTL` của probe cuối cùng gửi trước reply đầu tiên:** **`TTL = [...]`** (tại gói `No. [...]`).

---

### 2.3. Câu 10.3 — Các gói Probe bị Wireshark giải mã nhầm thành `DNS`

- **Tóm tắt câu hỏi:** Áp dụng bộ lọc `dns`. Wireshark có giải mã probe nào thành **`DNS`** không? Đó là những gói nào, vì sao bị giải mã như vậy, và chúng có phải bản tin DNS thật sự không?
- **Display Filter:** `dns` (hoặc `dns && ip.dst == 8.8.8.8`)
- **Packet `No.` tham chiếu:** `No. [...]` *(liệt kê tất cả các gói UDP probe bị gắn Protocol `DNS`)*
- **Ảnh minh chứng:**
  `![Exp 10.3 - Traceroute UDP Probes Decoded as DNS](../screenshots/part3/exp10_3_decoded_as_dns.png)`
  > **`[Khoanh đỏ trên ảnh: Thanh filter dns, cột Protocol hiển thị DNS và nhãn [Malformed Packet: DNS] (hoặc nội dung DNS rác) ở gói có DstPort = 53]`**
- **Khung trả lời:**
  - **Có probe nào bị giải mã thành DNS không?** **Có** — cụ thể là gói **`No. [...]`** *(gói có `Destination Port = 53`, hoặc các gói có `Src/Dst Port = 53` tùy hành vi port)*. *(Nếu trong capture còn có gói DNS thật khác, ghi rõ cách phân biệt chỉ xét các probe gửi tới `8.8.8.8` với `TTL` nhỏ)*.
  - **Nguyên nhân:** Bộ phân tích giao thức (*dissector*) của Wireshark mặc định nhận diện giao thức ứng dụng dựa trên **well-known port**: bất kỳ gói UDP nào có cổng nguồn hoặc cổng đích bằng **`53`** đều tự động được Wireshark đưa vào bộ giải mã `DNS`.
  - **Chúng có phải bản tin DNS thật không?** **Không.** Phần payload của gói UDP probe chỉ là dữ liệu đệm vô nghĩa (*dummy/padding bytes*, thường là dãy ASCII `@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_` hoặc byte `0x00`) do `traceroute` nhét vào cho đủ kích thước gói tin, không tuân theo cấu trúc DNS Header/Question. Vì vậy Wireshark thường giải mã ra các giá trị vô nghĩa hoặc báo lỗi **`[Malformed Packet: DNS]`**.

---

## 3. Experiment 11 — ICMP Time Exceeded Replies *(6 điểm)*

*Display Filter gợi ý:* `icmp.type == 11`, `icmp.type == 3`, `ip.ttl == <x>`

### 3.1. Câu 11.1 — Phân tích gói `ICMP Time Exceeded` ở Hop 1 & Hop 3 và Phần Probe được Copy

- **Tóm tắt câu hỏi:** Đối với các gói trả lời từ **hop 1** và **hop 3**, ghi rõ `Source IP`, `ICMP Type` và `ICMP Code`. Phần nào của gói probe gốc được copy nhét vào bên trong bản tin ICMP?
- **Packet `No.` tham chiếu:** Reply Hop 1 `No. [...]` · Reply Hop 3 `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 11.1 - ICMP Time Exceeded Hop 1 & Hop 3 Inner Payload](../screenshots/part3/exp11_1_hop1_hop3_icmp.png)`
  > **`[Khoanh đỏ trên ảnh: Source IP, ICMP Type: 11, Code: 0, và phần IPv4 Header + 8 byte UDP Header gốc được copy lồng bên trong gói ICMP ở Hop 1 và Hop 3]`**
- **Bảng phân tích gói `ICMP Time Exceeded` ở Hop 1 & Hop 3 (Exp. 11):**

| Hop | Packet `No.` | `Source IP` (Router trả lời) | `ICMP Type` | `ICMP Code` | Phần của Probe gốc được copy bên trong ICMP payload |
| :-: | :---: | :--- | :---: | :---: | :--- |
| **Hop 1** | `[...]` | `[...]` *(Lưu ý: nếu chạy WSL 2 đây là virtual gateway)* | `11` *(Time-to-live exceeded)* | `0` *(Time to live exceeded in transit)* | IPv4 Header (`20B`) + `8B` đầu UDP Header (`SrcPort`, `DstPort`, `Len`, `Checksum`) |
| **Hop 3** | `[...]` | `[...]` | `11` *(Time-to-live exceeded)* | `0` *(Time to live exceeded in transit)* | IPv4 Header (`20B`) + `8B` đầu UDP Header (`SrcPort`, `DstPort`, `Len`, `Checksum`) |

- **Khung trả lời:**
  - **Phần probe gốc được copy vào payload ICMP:** Theo chuẩn **RFC 792**, khi router giảm `TTL` về `0` và hủy gói tin, nó đóng gói vào bên trong bản tin `ICMP Type 11, Code 0` toàn bộ **IP header gốc (`20 bytes`) cộng với ít nhất `8 bytes` đầu tiên của dữ liệu tầng giao vận gốc** (tức trọn vẹn **8-byte UDP header** gồm `Source Port`, `Destination Port`, `Length`, `Checksum` — hoặc đôi khi nhiều hơn theo RFC 1812). Chính `SrcPort`/`DstPort` lồng bên trong này là chìa khóa để `traceroute` biết reply thuộc về probe nào.

---

### 3.2. Câu 11.2 — Ghép cặp Probe ↔ Reply & Tính `RTT` đối chiếu Terminal

- **Tóm tắt câu hỏi:** Dùng thông tin copy đó (`Src/Dst Port` đối với UDP, hoặc `Identifier + Sequence number` đối với ICMP) để ghép chính xác **1 gói reply** với đúng **1 gói probe gốc** đã gây ra nó. Tính `RTT` từ hiệu hai timestamp và so sánh với thời gian in trên màn hình `traceroute`.
- **Ảnh minh chứng:**
  `![Exp 11.2 - Matching Probe to ICMP Reply & RTT Calculation](../screenshots/part3/exp11_2_match_rtt.png)`
  > **`[Khoanh đỏ trên ảnh: Cặp Source Port / Destination Port (hoặc ID/Seq) khớp nhau giữa gói Probe gốc và phần copy bên trong gói ICMP Reply, kèm cột Time của cả 2 gói]`**
- **Bảng đối chiếu ghép Probe ↔ Reply & Kiểm chứng `RTT` (Exp. 11):**

| Thuộc tính đối chiếu | Gói Probe gốc (`No. [...]`) | Gói ICMP Reply tương ứng (`No. [...]`) |
| :--- | :--- | :--- |
| **Hop / `TTL`** | `TTL = [...]` | Trả lời cho Hop `[...]` |
| **Thông tin định danh khớp nhau** | `Src Port = [...]`, `Dst Port = [...]` *(hoặc ID/Seq nếu ICMP)* | Inner copy: `Src Port = [...]`, `Dst Port = [...]` |
| **Timestamp trong Wireshark** | `T_probe = [...] s` | `T_reply = [...] s` |
| **RTT tính từ Wireshark** | **`RTT = (T_reply - T_probe) × 1000 = [...] ms`** | — |
| **RTT in trên Console `traceroute`** | **`[...] ms`** *(trích từ Hop `[...]` trong Mục 1.2)* | **Sai lệch:** `[...] ms` *(giải thích ngắn: thời gian xử lý/in ấn của user-space)* |

---

### 3.3. Câu 11.3 — Kiểm tra & Bằng chứng bắt buộc cho Hop `* * *`

- **Tóm tắt câu hỏi:** Chọn một hop bị in **`* * *`**. Dùng filter `ip.ttl == <x>` liệt kê các probe gửi cho hop đó, rồi dùng `icmp.type == 3` (*Destination Unreachable*) và `icmp.type == 11` để tìm mọi bản tin ICMP tham chiếu tới chúng (khớp theo port hoặc ICMP sequence number trong payload). **Bắt buộc có ảnh minh chứng** gói `ICMP Destination Unreachable` tìm thấy (khoanh đỏ `Type`, `Code`, `Source IP`, `copied probe ports`), hoặc nếu không có gói nào thì ảnh chụp filter cho thấy **0 gói khớp**. Giải thích vì sao ra `* * *`; nếu có reply đến muộn, so sánh timestamp với timeout của `traceroute`.
- **Hop `* * *` được chọn kiểm tra:** **Hop `[...]`** (`ip.ttl == [...]`)
- **Bảng liệt kê các Probe ở Hop `* * *` và kết quả dò tìm Reply:**

| Probe # của Hop `[...]` | Packet `No.` | `ip.ttl` | `Src Port` / `Dst Port` *(hoặc ID/Seq)* | Timestamp gửi (s) | Có gói `icmp.type == 3` hoặc `11` khớp không? | Packet `No.` Reply *(nếu có)* |
| :-: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | `[...]` | `[...]` | `[...] → [...]` | `[...]` | `[Không / Có — No. ...]` | `[...]` |
| **2** | `[...]` | `[...]` | `[...] → [...]` | `[...]` | `[Không / Có — No. ...]` | `[...]` |
| **3** | `[...]` | `[...]` | `[...] → [...]` | `[...]` | `[Không / Có — No. ...]` | `[...]` |

- **Ảnh minh chứng BẮT BUỘC (Exp 11.3):**
  - *Ảnh 1 (Liệt kê các probe gửi đi với `ip.ttl == <x>`):*
    `![Exp 11.3a - Probes Sent for Star Hop (ip.ttl == x)](../screenshots/part3/exp11_3a_star_hop_probes.png)`
    > **`[Khoanh đỏ trên ảnh: Thanh filter ip.ttl == <x> (&& ip.dst == 8.8.8.8) hiển thị đủ 3 gói probe và Port của chúng]`**
  - *Ảnh 2 (Bằng chứng tìm `icmp.type == 3` / khớp port của probe hop `* * *` — **BẮT BUỘC kể cả khi kết quả là 0 gói**):*
    `![Exp 11.3b - Evidence of ICMP Type 3 or Empty Filter for Star Hop](../screenshots/part3/exp11_3b_star_hop_icmp_evidence.png)`
    > **`[Khoanh đỏ trên ảnh: (Trường hợp CÓ gói ICMP Type 3): Type, Code, Source IP và copied probe ports; HOẶC (Trường hợp KHÔNG có gói nào): thanh Display Filter lọc theo icmp.type == 3 (hoặc theo port của probe) và khung danh sách packet trống / Displayed: 0]`**
- **Khung trả lời:**
  - **Có nhận được gói phản hồi nào cho các probe này không?** `[Không nhận được bất kỳ gói ICMP Type 3 hay Type 11 nào / Có nhận được gói ... nhưng ...]`.
  - **Giải thích nguyên nhân xuất hiện `* * *`:**
    - *(Nếu không có bất kỳ gói trả lời nào trong capture)*: Router trung gian tại hop `[...]` (hoặc tường lửa dọc đường / đích `8.8.8.8`) đã **chặn hoặc lặng lẽ hủy (*silently drop*)** các gói probe hoặc chặn không gửi trả bản tin ICMP `Time Exceeded` / `Destination Unreachable` (thường do cấu hình chống dò quét hoặc giới hạn tốc độ *ICMP rate-limiting*). Khi hết thời gian chờ (*timeout* mặc định 5 giây trên Linux `traceroute`), chương trình in dấu `*` cho mỗi probe không có phản hồi.
    - *(Nếu phát hiện có gói trả lời nhưng đến muộn hơn timeout — điền thêm tại đây)*: Đối chiếu `Timestamp(Reply) - Timestamp(Probe) = [...] s`, lớn hơn ngưỡng timeout `[5.0 s]` của `traceroute`, nên khi gói trả lời tới nơi thì `traceroute` đã kết thúc lượt đợi và in `*`.

---

### 3.4. Câu 11.4 — Kiểm tra Hop có nhiều địa chỉ IP (Multipath / ECMP Load Balancing)

- **Tóm tắt câu hỏi:** Quan sát output `traceroute`: có hop nào in **2 hoặc nhiều địa chỉ IP khác nhau trên cùng một dòng** không? Nếu có, dùng `ip.ttl == <x>` khớp từng reply với probe và giải thích vì sao các probe cùng `TTL` đi qua đường khác nhau (*multipath / load balancing*). Nếu không có, nêu rõ và giải thích ý nghĩa của hiện tượng này nếu nó xảy ra.
- **Ảnh minh chứng *(nếu có hop multipath trong trace)*:**
  `![Exp 11.4 - Multipath Hop Evidence](../screenshots/part3/exp11_4_multipath.png)` *(Xóa/bỏ dòng ảnh này nếu trong trace thực tế không có hop multipath, hoặc giữ nếu có)*
  > **`[Khoanh đỏ trên ảnh (nếu có): Các IP nguồn khác nhau trả lời cho cùng 1 giá trị ip.ttl == <x> và port khớp với từng probe]`**
- **Khung trả lời:**
  - **Quan sát trong log thực tế:** `[Trong output Step 1/Step 2 của nhóm, CÓ xuất hiện tại Hop <x> với các IP: ... / KHÔNG có hop nào in 2+ địa chỉ IP trên cùng một dòng]`.
  - *(Nếu CÓ, điền đối chiếu từng probe ở `ip.ttl == <x>`: Probe 1 port `[...]` → Reply `No. [...]` từ IP `[...]`; Probe 2 port `[...]` → Reply `No. [...]` từ IP `[...]`...)*
  - **Giải thích kỹ thuật (Multipath / ECMP Load Balancing):** Khi trên một dòng xuất hiện nhiều IP khác nhau ở cùng một giá trị `TTL`, điều đó chứng tỏ bộ định tuyến ở hop trước đó đang thực hiện **cân bằng tải đa đường (*ECMP — Equal-Cost Multi-Path load balancing*)**. Do `traceroute` thay đổi trường `Destination Port` (ở UDP) hoặc `Sequence Number` (ở ICMP) giữa các probe trong cùng một TTL, hàm băm định tuyến (*flow hash* trên 5-tuple) của router có thể đẩy các probe cùng `TTL` đi qua **các đường dẫn vật lý khác nhau**, dẫn đến chúng hết `TTL` tại các router khác nhau ở cùng bước nhảy.

---

## 4. Experiment 12 — ICMP Echo Probes (Step 2) *(5 điểm)*

*Display Filter gợi ý:* `ip.dst == 8.8.8.8 && icmp`, `icmp.type == 0`

### 4.1. Câu 12.1 — ICMP Type/Code & Các trường thay đổi qua từng Probe

- **Tóm tắt câu hỏi:** Các probe trong Step 2 dùng `ICMP Type` và `ICMP Code` nào? Những trường nào thay đổi từ probe này sang probe kế tiếp (`TTL`, `Identifier`, `Sequence number`)?
- **Packet `No.` tham chiếu:** Các gói ICMP Echo Request đầu tiên `No. [...], [...], [...], [...]`
- **Ảnh minh chứng:**
  `![Exp 12.1 - ICMP Echo Request Probes Fields](../screenshots/part3/exp12_1_icmp_echo_fields.png)`
  > **`[Khoanh đỏ trên ảnh: ICMP Type: 8 (Echo ping request), Code: 0, Identifier (BE/LE) và Sequence number trên 2 gói probe liên tiếp cùng giá trị IP Time to Live]`**
- **Bảng đối chiếu các trường của ICMP Echo Probes (Exp. 12):**

| Probe # | Packet `No.` | `IP TTL` | `ICMP Type` | `ICMP Code` | `ICMP Identifier` | `ICMP Sequence Number` |
| :-: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | `[...]` | `1` | `8` | `0` | `[...]` | `[...]` |
| **2** | `[...]` | `1` | `8` | `0` | `[...]` | `[...]` |
| **3** | `[...]` | `1` | `8` | `0` | `[...]` | `[...]` |
| **4** | `[...]` | `2` | `8` | `0` | `[...]` | `[...]` |
| ... *(probe cuối)* | `[...]` | `[...]` | `8` | `0` | `[...]` | `[...]` |

- **Khung trả lời:**
  - **ICMP Type & Code của Probe:** **`ICMP Type = 8`** (*Echo / ping request*) và **`ICMP Code = 0`**.
  - **Sự thay đổi giữa các probe kế tiếp:**
    - **`IP TTL`:** Giữ nguyên cho mỗi nhóm `3` probe (hoặc `1`/`3` tùy cấu hình), sau đó **tăng thêm `+1`** cho mỗi hop kế tiếp (`1, 1, 1, 2, 2, 2, ...`).
    - **`ICMP Identifier`:** **`[Cố định]`** giá trị `[...]` trong suốt phiên (đại diện cho PID/phiên tiến trình `traceroute` / `tracert` đang chạy để nhận diện gói trả lời của riêng mình).
    - **`ICMP Sequence number`:** **Tăng dần `+1`** qua từng probe (`1, 2, 3, 4...` trên Linux `traceroute -I`, hoặc tăng theo từng lượt trên Windows `tracert`) giúp phân biệt từng probe cụ thể bên trong phần payload copy của `ICMP Time Exceeded` (vì ICMP không có khái niệm `Src/Dst Port` như UDP).

---

### 4.2. Câu 12.2 — Cách Trace kết thúc & Tổng số Hop tới `8.8.8.8`

- **Tóm tắt câu hỏi:** Quá trình trace kết thúc như thế nào: `8.8.8.8` gửi lại bản tin gì và ở giá trị `TTL` nào? Có bao nhiêu hop từ máy host của bạn tới `8.8.8.8`?
- **Packet `No.` tham chiếu:** Probe cuối cùng tới đích `No. [...]` · Phản hồi từ `8.8.8.8` `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 12.2 - Trace End with ICMP Echo Reply from 8.8.8.8](../screenshots/part3/exp12_2_echo_reply_end.png)`
  > **`[Khoanh đỏ trên ảnh: Gói Echo (ping) reply (Type: 0, Code: 0) có Source IP 8.8.8.8 và giá trị TTL của gói Echo Request đã chạm tới đích]`**
- **Khung trả lời:**
  - **Bản tin kết thúc từ `8.8.8.8`:** Khi giá trị `TTL` đủ lớn để probe chạm được tới đích `8.8.8.8` trước khi `TTL` về `0`, máy chủ `8.8.8.8` phản hồi bằng bản tin **`ICMP Type 0, Code 0` (`Echo (ping) reply`)** ở gói `No. [...]`, khớp đúng `Identifier` và `Sequence Number` của gói probe `No. [...]` có **`TTL = [...]`**. Khi nhận được `Echo Reply` từ chính IP đích, `traceroute` biết đã tới nơi và dừng chương trình.
  - **Tổng số hop từ host tới `8.8.8.8`:** **`[...]` hops**.

---

### 4.3. Câu 12.3 — Đối chiếu lệnh `tracert` trên Windows

- **Tóm tắt câu hỏi:** Dành cho người dùng Windows: `tracert` tương ứng với lệnh `traceroute` nào trong hai bước trên, và tại sao Step 1 (`traceroute -p 53`) không thể tái hiện bằng `tracert`?
- **Khung trả lời:**
  - **Tương ứng với lệnh nào:** Lệnh **`tracert`** tích hợp sẵn trên Windows gửi các gói **`ICMP Echo Request` (`Type 8, Code 0`)**, nên nó tương ứng trực tiếp với **Step 2 (`traceroute -I 8.8.8.8`)**.
  - **Tại sao Step 1 không thể thực hiện bằng `tracert` trên Windows:** Công cụ `tracert` của Windows được thiết kế cố định chỉ dùng giao thức **ICMP Echo**, **không hỗ trợ tham số `-p`** để chỉ định cổng đích và **không có chế độ gửi UDP probes**. Do đó, để chạy Step 1 (`traceroute -n -p 53 8.8.8.8`), người dùng Windows bắt buộc phải thực hiện thông qua **WSL (Ubuntu)** hoặc máy Linux/macOS.

---

## 5. Experiment 13 — UDP vs. ICMP Side by Side *(5 điểm)*

### 5.1. Câu 13.1 — Bảng so sánh tổng hợp Step 1 (UDP) vs. Step 2 (ICMP)

- **Tóm tắt câu hỏi:** Điền bảng so sánh Step 1 và Step 2 theo đủ 5 tiêu chí: số hop hiển thị, hop cuối cùng có trả lời, số dòng `*`, tổng số probe đã gửi, và cách trace kết thúc.
- **Bảng so sánh tổng hợp Step 1 (UDP) vs. Step 2 (ICMP) (Exp. 13 — Bảng bắt buộc):**

| Tiêu chí so sánh | Step 1: UDP Probes (`traceroute -n -p 53 8.8.8.8`) | Step 2: ICMP Echo Probes (`[...]`) |
| :--- | :---: | :---: |
| **1. Number of hops shown** *(Số hop hiển thị trên console)* | `[...]` *(thường `30` — max hops)* | `[...]` *(bằng đúng số hop tới `8.8.8.8`)* |
| **2. Last hop that replied** *(Hop cuối cùng có trả lời & IP)* | `Hop [...]` *(IP: `[...]`)* | `Hop [...]` *(IP: `8.8.8.8`)* |
| **3. Number of `*` lines** *(Số dòng toàn `* * *`)* | `[...]` dòng | `[...]` dòng |
| **4. Total probes sent** *(Tổng số UDP/ICMP probe đã gửi trong capture)* | `[...]` probes *(đếm từ `ip.dst == 8.8.8.8 && udp`)* | `[...]` probes *(đếm từ `ip.dst == 8.8.8.8 && icmp`)* |
| **5. How the trace ended** *(Cách thức trace kết thúc)* | `[Chạm giới hạn max hops (30) mà không nhận được tín hiệu kết thúc từ 8.8.8.8]` | `[Nhận được ICMP Echo Reply (Type 0, Code 0) từ 8.8.8.8 tại Hop ...]` |

---

### 5.2. Câu 13.2 — UDP Trace có chạm tới `8.8.8.8` không? Giải thích kết quả thực tế

- **Tóm tắt câu hỏi:** Đường dò UDP (*UDP trace*) có chạm tới được `8.8.8.8` không? Về mặt lý thuyết, ta kỳ vọng đích sẽ trả lời gì cho một UDP probe, và thực tế bạn quan sát được gì trong file bắt gói? Kết hợp bảng của **Experiment 10**, hãy chỉ ra chính xác những probe nào đã thực sự chạm tới dịch vụ DNS (`port 53`) của `8.8.8.8` và giải thích kết quả đó.
- **Khung trả lời:**
  - **UDP trace có hiển thị chạm tới `8.8.8.8` không?** Trên màn hình console Step 1, `traceroute` **[không hiển thị `8.8.8.8` hoàn tất / chỉ in `* * *` từ hop ... đến hop 30]** — tuy nhiên về mặt mạng lưới, các gói probe có `TTL >= [số hop tới đích]` thực tế đã đi tới được `8.8.8.8`!
  - **Kỳ vọng lý thuyết vs. Quan sát thực tế:**
    - *Kỳ vọng chuẩn của UDP traceroute:* Thông thường `traceroute` gửi UDP probe tới một dải **cổng cao ít dùng (`33434+`)** để khi gói chạm tới máy đích, hệ điều hành máy đích thấy cổng đóng nên trả về **`ICMP Destination Unreachable — Port Unreachable` (`Type 3, Code 3`)**, báo hiệu cho `traceroute` dừng lại.
    - *Thực tế quan sát với `-p 53` trong capture:* Trong `traceroute.pcapng`, khi kiểm tra các probe gửi tới `8.8.8.8` với `TTL >= [số hop tới đích]`, ta quan sát thấy **`[không nhận được ICMP Port Unreachable (Type 3, Code 3) nào / hoặc nhận được ... từ ...]`**.
  - **Kết hợp bảng Experiment 10 — Những probe nào thực sự chạm tới dịch vụ DNS (`port 53`) của `8.8.8.8`?**
    - *(Dựa vào quy luật port trong bảng Exp. 10 của TV3 — chọn đúng trường hợp thực tế của OS bạn chạy)*:
      - **Nếu `DstPort` tăng dần từ `53` (`53, 54, 55, 56...` trên Linux `traceroute`):** Chỉ duy nhất **Probe #1 (`No. [...]`, `TTL = 1`, `DstPort = 53`)** nhắm vào cổng `53`, nhưng vì `TTL = 1` nên nó đã bị **hết TTL và hủy ngay tại Hop 1** chứ **không bao giờ chạm tới `8.8.8.8`**! Tất cả các probe có `TTL >= [số hop tới đích]` (đủ sức đi tới `8.8.8.8`) lúc này đều mang **`DstPort` rất lớn** (`[VD: từ ... đến ...]`) — và việc chúng ra `* * *` là do firewall dọc đường hoặc chính `8.8.8.8` chặn/drop lưu lượng UDP port cao hoặc không trả `ICMP Port Unreachable` ra Internet.
      - **Nếu `DstPort` cố định là `53` (hoặc một số cấu hình khác):** Các probe có `TTL >= [số hop tới đích]` đã mang `DstPort = 53` đi tới được dịch vụ DNS đang mở của `8.8.8.8`; vì **port `53` đang mở**, `8.8.8.8` không trả `ICMP Port Unreachable`, đồng thời phần payload rác của traceroute **không phải bản tin DNS hợp lệ** nên dịch vụ DNS của `8.8.8.8` lờ đi (*silent discard*) → kết quả là `traceroute` không nhận được phản hồi và in `* * *` cho đến hết 30 hops!

---

### 5.3. Câu 13.3 — Thái độ khác nhau của Router/Firewall & Lựa chọn phương pháp dò đường tới DNS Server

- **Tóm tắt câu hỏi:** Tại sao các router và firewall thường đối xử khác nhau giữa UDP probes và ICMP Echo probes? Nếu cần dò đường tới một **máy chủ DNS**, bạn sẽ chọn phương pháp nào và tại sao?
- **Khung trả lời:**
  - **Tại sao router và firewall đối xử khác nhau giữa UDP probes và ICMP Echo probes:**
    1. **Mức độ kiểm soát bảo mật:** Firewall doanh nghiệp và máy chủ Internet (như `8.8.8.8`) thường lọc chặt hoặc drop lặng lẽ các gói UDP tới các cổng ngẫu nhiên/cổng dịch vụ không hợp lệ để giảm bề mặt tấn công (chống *port scanning*, *UDP flood*, *DNS amplification*), đồng thời nhiều hệ thống tắt gửi trả `ICMP Port Unreachable` để tránh rò rỉ thông tin dịch vụ.
    2. **Ưu tiên chẩn đoán của ICMP Echo:** Trong khi đó, `ICMP Echo Request / Echo Reply` (ping) là công cụ chẩn đoán cơ bản phổ biến nên nhiều public server (trong đó có `8.8.8.8`) chủ động mở cho phép phản hồi `Echo Reply`, giúp trace bằng ICMP chạm được tới đích và nhận biết điểm cuối rõ ràng. *(Ngược lại, tại một số mạng nội bộ chặn ping nhưng mở DNS thì UDP/TCP probe trên cổng `53` lại xuyên qua được firewall)*.
  - **Lựa chọn phương pháp để dò đường tới một máy chủ DNS & Lý do:**
    - Có thể chọn **`ICMP Echo` (`traceroute -I`)** nếu muốn xác định trọn vẹn đường đi và điểm kết thúc rõ ràng qua `Echo Reply` tới một public DNS như `8.8.8.8` mà không bị kẹt timeout ở các hop cuối hay nhầm lẫn với cổng dịch vụ DNS.
    - Hoặc trong trường hợp đường mạng có **firewall chặn ICMP (`Echo`) nhưng cho phép lưu lượng DNS**, nên dùng **UDP (hoặc TCP) probe giữ cố định cổng đích `53`** (trên thực tế dùng các công cụ hỗ trợ fixed port như `traceroute -U -p 53` hoặc `TCP SYN` tới port `53` như `tcptraceroute` / `traceroute -T -p 53`) vì gói tin đi theo đúng chính sách firewall của dịch vụ DNS thực tế — dù phải chấp nhận hop đích có thể im lặng nếu dùng UDP payload không hợp lệ.
