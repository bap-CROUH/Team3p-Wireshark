# Part 1: DNS over UDP vs. DNS over TCP *(36 điểm)*

- **Phụ trách:** Thành viên 1 (`part1-dns`)
- **File capture tham chiếu:** `Package/dns_udp_tcp.pcapng`
- **File log console:** `docs/console_logs/part1_nslookup.txt`
- **Thư mục ảnh minh chứng:** `docs/screenshots/part1/`
- **Mục tiêu thực nghiệm:** Truy vấn cùng một tên miền `tuoitre.vn` bằng `nslookup` tương tác qua 3 kịch bản: *(1)* UDP thường tới `8.8.8.8`, *(2)* ép sử dụng TCP bằng `set vc`, và *(3)* truy vấn trực tiếp Root Name Server nhận phản hồi bị cắt gói (`TC=1`) khiến client tự động fallback sang TCP.

---

> [!CAUTION]
> ## ⚠️ LƯU Ý BẮT BUỘC TRƯỚC KHI ĐIỀN
> 1. **Môi trường chạy lệnh:** Bắt buộc thực hiện trên **WSL (Ubuntu) / Linux / macOS**. **Không dùng** `nslookup` mặc định của Windows vì in định dạng khác và không tự động retry qua TCP ổn định khi nhận cờ `TC=1`.
> 2. **Xóa DNS cache cục bộ trước khi bắt gói:** Chạy `resolvectl flush-caches` (Linux/WSL), `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder` (macOS), hoặc `ipconfig /flushdns` (Windows host nếu chạy qua card Windows) trước khi Start Capture trong Wireshark (không đặt Capture Filter).
> 3. **Bẫy mất điểm ở Step 5:** Phải gõ lại **`set type=a`** trước Step 5; nếu không `nslookup` vẫn giữ `type=ns` từ Step 4. Kiểm tra trong log phải xuất hiện dòng `;; Truncated, retrying in TCP mode.` và `*** Can't find tuoitre.vn: No answer`.
> 4. **Khóa cứng file capture trước khi ghi số `No.`:** Lưu toàn bộ phiên bắt gói thành `Package/dns_udp_tcp.pcapng` rồi **khóa cứng**. Tuyệt đối **không** dùng *File → Export Specified Packets* để cắt lọc gói sau khi đã ghi số `No.` (vì Wireshark sẽ đánh số lại toàn bộ cột `No.`).
> 5. **Quy tắc ảnh chụp (0 điểm nếu thiếu):** Mọi ảnh chụp đưa vào báo cáo **bắt buộc phải khoanh đỏ / mũi tên / highlight** trực tiếp vào trường dữ liệu trả lời câu hỏi. Ảnh trơn không đánh dấu không được tính điểm bằng chứng.

---

## 1. Thông Tin Môi Trường & Full Interactive `nslookup` Console Log (Steps 1–5 kèm `set debug`)

### 1.1. Khai báo môi trường thực nghiệm

| Hạng mục | Giá trị thực tế *(TV1 điền)* |
| :--- | :--- |
| **Hệ điều hành chạy `nslookup`** | `[VD: Ubuntu 22.04 LTS trên WSL 2 / Linux / macOS ...]` |
| **Interface bắt gói trên Wireshark** | `[VD: Wi-Fi / Ethernet / vEthernet (WSL)]` |
| **Lệnh xóa DNS Cache đã chạy** | `[VD: resolvectl flush-caches && ipconfig /flushdns]` |
| **IP máy nguồn (Client IP)** | `[...]` |
| **Root Server đã chọn ở Step 4–5** | `[VD: a.root-servers.net — IP: 198.41.0.4]` |

### 1.2. Full Interactive `nslookup` Console Log (Steps 1–5 kèm `set debug`)

> **Hướng dẫn:** Dán **nguyên văn 100%** toàn bộ phiên terminal từ lúc gõ `nslookup` ở Step 1 đến khi `exit` sau phần `set debug` ở Step 5 (đồng thời lưu bản gốc vào `docs/console_logs/part1_nslookup.txt`).

```text
# === DÁN FULL CONSOLE LOG TẠI ĐÂY (Steps 1–5 + set debug) ===
$ nslookup
> server 8.8.8.8
[... dán output Step 1 ...]

> tuoitre.vn
[... dán output Step 2 — UDP thường ...]

> set vc
> tuoitre.vn
[... dán output Step 3 — forced TCP ...]
> set novc

> set type=ns
> .
[... dán output Step 4a — danh sách Root Servers ...]
> set type=a
> a.root-servers.net
[... dán output Step 4b — phân giải IP Root Server ...]

> server <IP_root_server>
> tuoitre.vn
;; Truncated, retrying in TCP mode.
*** Can't find tuoitre.vn: No answer
[... dán output Step 5a — tự động fallback TCP ...]

> set debug
> tuoitre.vn
[... dán FULL output Step 5b — set debug gồm các phần HEADER, QUESTIONS, ANSWERS, AUTHORITY, ADDITIONAL ...]
> exit
```

---

## 2. Experiment 1 — The DNS Message over UDP (Step 2) *(7 điểm)*

*Display Filter gợi ý:* `dns && udp && dns.qry.name == "tuoitre.vn"`

### 2.1. Câu 1.1 — Số Packet, Giao thức giao vận, Cổng dịch vụ & Thiết lập kết nối

- **Tóm tắt câu hỏi:** Cho biết số packet `No.` của DNS Query và DNS Response (Step 2). Giao thức giao vận nào mang chúng? `Source Port` và `Destination Port` của hai gói là gì? Cổng nào định danh dịch vụ DNS, bên nào sử dụng cổng đó, và tại sao client dùng một cổng khác? Trước gói Query có gói tin nào thiết lập kết nối không?
- **Packet `No.` tham chiếu:**
  - DNS Query (UDP): `No. [...]`
  - DNS Response (UDP): `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 1.1 - DNS UDP Ports & Packet No.](../screenshots/part1/exp1_1_udp_ports.png)`
  > **`[Khoanh đỏ trên ảnh: Cột No. của cả 2 gói Query/Response, dòng User Datagram Protocol với Source Port và Destination Port = 53]`**
- **Khung trả lời:**
  - **Packet `No.` & Giao thức:** Gói DNS Query là `No. [...]` và gói DNS Response là `No. [...]`, đều được đóng gói bởi giao thức giao vận **UDP** (*User Datagram Protocol*).
  - **Chi tiết Port:**
    - Gói Query (`No. [...]`, Client → Server `8.8.8.8`): `Source Port = [...]`, `Destination Port = 53`.
    - Gói Response (`No. [...]`, Server `8.8.8.8` → Client): `Source Port = 53`, `Destination Port = [...]`.
  - **Cổng dịch vụ & Ephemeral Port:** Cổng **`53`** là *well-known port* định danh dịch vụ **DNS**, do phía **DNS Server (`8.8.8.8`)** lắng nghe và sử dụng. Phía **Client** sử dụng một cổng tạm thời (*ephemeral port*, giá trị `[...]`) do hệ điều hành cấp phát ngẫu nhiên nhằm phân biệt các tiến trình/phiên truy vấn đồng thời trên cùng máy trạm và giúp hệ điều hành định tuyến gói phản hồi về đúng socket của tiến trình `nslookup`.
  - **Thiết lập kết nối:** **Không có** bất kỳ gói tin nào trước gói Query để thiết lập kết nối vì **UDP là giao thức phi kết nối (*connectionless*)**, client gửi thẳng DNS Query ngay lập tức mà không qua bắt tay.

---

### 2.2. Câu 1.2 — 6 trường DNS Header & Cơ chế khớp Query–Response

- **Tóm tắt câu hỏi:** Mở rộng tầng `Domain Name System` của gói Query và liệt kê 6 trường Header (`Transaction ID`, `Flags`, `Questions`, `Answer RRs`, `Authority RRs`, `Additional RRs`). Giải thích công dụng từng trường và cách client khớp Response với đúng Query của mình.
- **Packet `No.` tham chiếu:** Query `No. [...]` · Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 1.2 - DNS Header Fields & Transaction ID](../screenshots/part1/exp1_2_header_txid.png)`
  > **`[Khoanh đỏ trên ảnh: Transaction ID trên cả gói Query và gói Response, cùng 4 bộ đếm Questions / Answer RRs / Authority RRs / Additional RRs]`**
- **Bảng 6 trường DNS Header (Exp. 1):**

| Trường DNS Header | Giá trị ở Query (`No. [...]`) | Giá trị ở Response (`No. [...]`) | Công dụng / Ý nghĩa kỹ thuật |
| :--- | :---: | :---: | :--- |
| **`Transaction ID`** | `0x[...]` | `0x[...]` | Mã định danh 16-bit ngẫu nhiên do client tạo để ghép cặp chính xác gói Response với Query tương ứng. |
| **`Flags`** | `0x[...]` | `0x[...]` | Trường 16-bit chứa các cờ điều khiển và trạng thái bản tin DNS (`QR`, `Opcode`, `AA`, `TC`, `RD`, `RA`, `Z`, `RCODE`). |
| **`Questions`** | `[1]` | `[1]` | Số lượng bản ghi câu hỏi trong phần `Queries` (Question section). |
| **`Answer RRs`** | `[0]` | `[...]` | Số lượng Resource Records (RRs) trả lời nằm trong phần `Answers`. |
| **`Authority RRs`** | `[0]` | `[...]` | Số lượng bản ghi Name Server ủy quyền trong phần `Authoritative nameservers`. |
| **`Additional RRs`** | `[0 hoặc 1 nếu có OPT]` | `[...]` | Số lượng bản ghi bổ sung (như `OPT` EDNS0 hoặc glue records) trong phần `Additional records`. |

- **Khung trả lời bổ sung (Cơ chế khớp Query–Response):**
  - Client khớp gói Response về đúng Query dựa trên sự trùng khớp đồng thời của **`Transaction ID` (`0x[...]`)** trong DNS Header và **cặp địa chỉ IP / số hiệu Port (4-tuple socket)** gồm `(Server IP: 8.8.8.8, Server Port: 53) → (Client IP, Client Ephemeral Port: [...])`.

---

### 2.3. Câu 1.3 — Phần Question & Cách mã hóa nhãn tên miền `tuoitre.vn` (Packet Bytes Pane)

- **Tóm tắt câu hỏi:** Trong phần `Question`, `Name`, `Type` và `Class` là gì? Trong khung **Packet Bytes pane**, chỉ ra cách tên miền `tuoitre.vn` được mã hóa theo định dạng nhãn độ dài (*length-prefixed labels*).
- **Packet `No.` tham chiếu:** Query `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 1.3 - DNS Question & Length-Prefixed Labels](../screenshots/part1/exp1_3_question_hex.png)`
  > **`[Khoanh đỏ trên ảnh: Nhánh Queries (Name, Type, Class) ở Packet Details pane và chuỗi byte hex 07 74 75 6f 69 74 72 65 02 76 6e 00 ở Packet Bytes pane]`**
- **Khung trả lời:**
  - **Thông tin phần `Queries`:**
    - `Name`: `tuoitre.vn`
    - `Type`: `A` (Host Address — phân giải tên miền sang địa chỉ IPv4 32-bit, mã `0x0001`)
    - `Class`: `IN` (Internet, mã `0x0001`)
  - **Giải thích mã hóa *length-prefixed labels* trong Packet Bytes pane:**
    - Theo chuẩn DNS (RFC 1035), dấu chấm `.` không được lưu trực tiếp mà tên miền được tách thành chuỗi các nhãn (*labels*), mỗi nhãn bắt đầu bằng **1 byte độ dài** theo sau bởi các byte ký tự ASCII của nhãn đó, và kết thúc toàn bộ tên miền bằng **1 byte `0x00`** (nhãn rỗng — root label):
    - Chuỗi hex quan sát được: **`07 74 75 6f 69 74 72 65 02 76 6e 00`**
      - `07` (`7` byte) + `74 75 6f 69 74 72 65` = `"tuoitre"`
      - `02` (`2` byte) + `76 6e` = `"vn"`
      - `00` = byte null kết thúc tên miền (root `.`).

---

### 2.4. Câu 1.4 — Phân tích 7 cờ DNS Flags trong gói Response

- **Tóm tắt câu hỏi:** Trong gói Response, ghi rõ giá trị và ý nghĩa của `QR`, `Opcode`, `AA`, `TC`, `RD`, `RA` và `RCODE`. Ai là người yêu cầu đệ quy (*recursion*), và server có hỗ trợ đệ quy không?
- **Packet `No.` tham chiếu:** Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 1.4 - DNS Response Flags](../screenshots/part1/exp1_4_response_flags.png)`
  > **`[Khoanh đỏ trên ảnh: Toàn bộ nhánh Flags đã mở rộng trong gói Response (QR, Opcode, AA, TC, RD, RA, RCODE)]`**
- **Bảng 7 cờ DNS Flags (Exp. 1):**

| Cờ (Flag) | Độ dài | Giá trị trong Query (`No. [...]`) | Giá trị trong Response (`No. [...]`) | Ý nghĩa kỹ thuật |
| :--- | :---: | :---: | :---: | :--- |
| **`QR`** *(Query/Response)* | 1 bit | `0` | `[1]` | `0` = bản tin truy vấn (Query); `1` = bản tin phản hồi (Response). |
| **`Opcode`** | 4 bit | `0` | `[0]` | Loại truy vấn: `0` = `Standard query` (truy vấn chuẩn). |
| **`AA`** *(Authoritative Answer)* | 1 bit | — | `[0]` | `0` = Server trả lời không phải máy chủ có thẩm quyền (*non-authoritative*) cho `tuoitre.vn` (`8.8.8.8` là public recursive resolver). |
| **`TC`** *(Truncated)* | 1 bit | `0` | `[0]` | `0` = Bản tin không bị cắt ngắn (nằm gọn trong giới hạn UDP). |
| **`RD`** *(Recursion Desired)* | 1 bit | `[1]` | `[1]` | `1` = Client yêu cầu server thực hiện truy vấn đệ quy giúp mình (giá trị được sao chép lại vào Response). |
| **`RA`** *(Recursion Available)* | 1 bit | `0` | `[1]` | `1` = Server thông báo có hỗ trợ thực hiện truy vấn đệ quy cho client. |
| **`RCODE`** *(Response Code)* | 4 bit | `0` | `[0]` | Mã trạng thái phản hồi: `0` = `No error` (truy vấn thành công). |

- **Khung trả lời:**
  - **Ai yêu cầu đệ quy:** **Client (`nslookup`)** là bên yêu cầu đệ quy bằng cách bật cờ **`RD = 1`** (*Recursion Desired*) trong gói DNS Query `No. [...]`.
  - **Server có hỗ trợ không:** **Có**, máy chủ DNS **`8.8.8.8`** bật cờ **`RA = 1`** (*Recursion Available*) trong gói Response `No. [...]` và thực hiện phân giải đệ quy để trả về trực tiếp địa chỉ IP của `tuoitre.vn`.

---

### 2.5. Câu 1.5 — Answer Resource Records, TTL, Kích thước UDP & Thời gian phản hồi

- **Tóm tắt câu hỏi:** Liệt kê toàn bộ Answer Resource Records (`Name`, `Type`, `Class`, `TTL`, `Data`). `TTL` cho DNS client/resolver biết điều gì? Cho biết `UDP Length` của Query và Response, và server mất bao lâu để trả lời?
- **Packet `No.` tham chiếu:** Query `No. [...]` · Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 1.5 - Answers, TTL, UDP Length & Response Time](../screenshots/part1/exp1_5_answers_length_time.png)`
  > **`[Khoanh đỏ trên ảnh: Khối Answers (Name, Type, Class, TTL, Address), dòng Length trong User Datagram Protocol của Query/Response, và trường [Time: ... seconds] trong DNS Response]`**
- **Bảng Answer Resource Records (Exp. 1):**

| # | `Name` | `Type` | `Class` | `TTL` (giây) | `Address / Data` |
| :-: | :--- | :---: | :---: | :---: | :--- |
| 1 | `tuoitre.vn` | `A` | `IN` | `[...]` | `[...]` |
| 2 | `[nếu có bản ghi thứ 2]` | `A` | `IN` | `[...]` | `[...]` |
| ... | *(thêm dòng nếu có thêm IP)* | | | | |

- **Khung trả lời:**
  - **Ý nghĩa của `TTL` (*Time To Live*):** Chỉ định khoảng thời gian tối đa (tính bằng giây, ở đây là `[...]` giây) mà DNS client hoặc local resolver được phép lưu đệm (*cache*) bản ghi này trong bộ nhớ trước khi phải xóa bỏ và gửi truy vấn mới tới DNS server để lấy dữ liệu cập nhật.
  - **Kích thước tầng UDP (`UDP Length`):**
    - Gói Query (`No. [...]`): `UDP Length = [...] bytes` *(gồm 8 bytes UDP header + `[...]` bytes DNS payload)*.
    - Gói Response (`No. [...]`): `UDP Length = [...] bytes` *(gồm 8 bytes UDP header + `[...]` bytes DNS payload)*.
    - *(Lưu ý kiểm tra Frame Length trên dây: Query = `[...]` bytes, Response = `[...]` bytes — số liệu này dùng cho Exp. 3).*
  - **Thời gian phản hồi (*Response Time*):**
    - Timestamp Query (`No. [...]`): `[...]` s
    - Timestamp Response (`No. [...]`): `[...]` s
    - Thời gian server `8.8.8.8` trả lời (`[Time: ...]` trong Wireshark): **`[...]` seconds** (`[...] ms`).

---

## 3. Experiment 2 — Forcing DNS over TCP (Step 3) *(7 điểm)*

*Display Filter gợi ý:* `tcp.flags.syn == 1 && tcp.port == 53` rồi lọc theo luồng `tcp.stream eq <N>`

### 3.1. Câu 2.1 — Chuỗi gói Handshake, Query/Response & Connection Close

- **Tóm tắt câu hỏi:** Cho biết số packet `No.` của TCP Handshake (`SYN`, `SYN-ACK`, `ACK`), DNS Query, DNS Response và quá trình đóng kết nối (`FIN`/`ACK`). Bên nào chủ động đóng kết nối trước?
- **Stream tham chiếu:** `tcp.stream eq [...]`
- **Ảnh minh chứng:**
  `![Exp 2.1 - DNS over TCP Stream Flow](../screenshots/part1/exp2_1_tcp_stream.png)`
  > **`[Khoanh đỏ trên ảnh: Thanh filter tcp.stream eq <N>, cột No. và cột Info của toàn bộ các gói SYN, SYN-ACK, ACK, DNS Query, DNS Response, và các gói FIN/ACK đóng kết nối]`**
- **Bảng tổng hợp các gói trong luồng TCP (Step 3):**

| Giai đoạn | Vai trò gói tin | Packet `No.` | Hướng truyền | Cờ TCP chính / Info | Frame `Length` (bytes) | Timestamp (s) |
| :--- | :--- | :---: | :--- | :--- | :---: | :---: |
| **1. TCP Handshake** | `SYN` | `[...]` | Client → `8.8.8.8` | `[SYN]` | `[...]` | `[...]` |
| | `SYN-ACK` | `[...]` | `8.8.8.8` → Client | `[SYN, ACK]` | `[...]` | `[...]` |
| | `ACK` | `[...]` | Client → `8.8.8.8` | `[ACK]` | `[...]` | `[...]` |
| **2. Trao đổi DNS** | DNS Query (TCP) | `[...]` | Client → `8.8.8.8` | `[PSH, ACK]` · Standard query `A tuoitre.vn` | `[...]` | `[...]` |
| | *(ACK trung gian nếu có)* | `[...]` | `8.8.8.8` → Client | `[ACK]` *(ghi nếu có)* | `[...]` | `[...]` |
| | DNS Response (TCP) | `[...]` | `8.8.8.8` → Client | `[PSH, ACK]` · Standard query response | `[...]` | `[...]` |
| | *(ACK cho Response nếu có)* | `[...]` | Client → `8.8.8.8` | `[ACK]` *(ghi nếu có)* | `[...]` | `[...]` |
| **3. Connection Close** | `FIN` đầu tiên | `[...]` | `[Client/Server → ...]` | `[FIN, ACK]` | `[...]` | `[...]` |
| | Phản hồi đóng kết nối | `[...]` | `[...]` | `[FIN, ACK]` / `[ACK]` | `[...]` | `[...]` |
| | Xác nhận cuối *(nếu có)* | `[...]` | `[...]` | `[ACK]` | `[...]` | `[...]` |

- **Khung trả lời:**
  - **Bên nào đóng kết nối trước:** Căn cứ vào gói `FIN` đầu tiên ở `No. [...]` (hướng `[Client → 8.8.8.8]` hoặc `[8.8.8.8 → Client]`), bên chủ động gửi `FIN` đóng kết nối trước là **`[Client / Server]`** *(giải thích ngắn theo hành vi thực tế quan sát được: ví dụ sau khi nhận được DNS Response, client `nslookup` hoàn tất truy vấn nên chủ động đóng socket TCP)*.

---

### 3.2. Câu 2.2 — Trường `2-byte Length` prefix trong DNS over TCP

- **Tóm tắt câu hỏi:** Trong các TCP segment mang DNS Query và Response, tìm trường **`2-byte Length`** đứng trước DNS Header. Giá trị của chúng là bao nhiêu, và tại sao trường này cần thiết trên TCP nhưng không cần trên UDP?
- **Packet `No.` tham chiếu:** TCP Query `No. [...]` · TCP Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 2.2 - DNS over TCP 2-byte Length Prefix](../screenshots/part1/exp2_2_length_prefix.png)`
  > **`[Khoanh đỏ trên ảnh: Trường Length: <giá trị> trong nhánh Domain Name System (TCP) ở Packet Details và 2 byte hex tương ứng đầu TCP payload trong Packet Bytes pane ở cả Query và Response]`**
- **Khung trả lời:**
  - **Giá trị trường `2-byte Length` prefix:**
    - Trong gói DNS Query (`No. [...]`): `Length = [...] bytes` (hex: `0x[...]`).
    - Trong gói DNS Response (`No. [...]`): `Length = [...] bytes` (hex: `0x[...]`).
  - **Tại sao TCP cần trường `Length` này còn UDP thì không (RFC 1035 §4.2.2, RFC 7766):**
    - **UDP** là giao thức truyền thông điệp rời rạc (*message-oriented / datagram-based*): mỗi UDP datagram mang trọn vẹn đúng một bản tin DNS và bản thân UDP header đã có trường `Length` định nghĩa ranh giới datagram, nên tầng ứng dụng biết chính xác nơi bắt đầu và kết thúc của bản tin DNS.
    - **TCP** là giao thức hướng luồng byte liên tục (*byte-stream protocol*), không bảo toàn ranh giới bản tin (*no message boundaries*): một bản tin DNS có thể bị tách qua nhiều TCP segment hoặc nhiều bản tin DNS có thể gộp chung vào một luồng TCP. Do đó, chuẩn DNS over TCP bắt buộc chèn **2 byte Length prefix** ngay trước mỗi DNS message để bên nhận biết chính xác cần đọc bao nhiêu byte mới hoàn chỉnh một bản tin DNS.

---

### 3.3. Câu 2.3 — Cổng TCP, So sánh bản tin DNS với Exp. 1 & Tính tách biệt tầng

- **Tóm tắt câu hỏi:** DNS dùng cổng nào trên TCP? Có giống UDP không? So sánh chính bản tin DNS bên trong (Header fields, Flags, Question, Answer RRs) giữa Step 3 và Experiment 1: điểm nào giống, điểm nào khác? Điều này cho thấy gì về sự tách biệt giữa tầng Ứng dụng và tầng Giao vận?
- **Packet `No.` tham chiếu:** So sánh Exp. 1 (`No. [...] / [...]`) với Exp. 2 (`No. [...] / [...]`)
- **Khung trả lời:**
  - **Server port trên TCP:** DNS trên TCP vẫn sử dụng cổng **`53`** (`Destination Port = 53` ở gói Query, `Source Port = 53` ở gói Response), **giống hệt** cổng dịch vụ trên UDP.
  - **So sánh cấu trúc bản tin DNS bên trong giữa Step 3 (TCP) và Experiment 1 (UDP):**
    - **Điểm giống nhau:** Toàn bộ cấu trúc bản tin DNS tầng Ứng dụng đều giữ nguyên chuẩn: `Questions = 1`, phần `Question` (`Name: tuoitre.vn`, `Type: A`, `Class: IN` và cách mã hóa nhãn), các cờ `Flags` (Query: `QR=0, RD=1`; Response: `QR=1, AA=0, TC=0, RD=1, RA=1, RCODE=0`), và danh sách `Answer RRs` trả về cùng địa chỉ IP cho `tuoitre.vn` *(chỉ có `TTL` giảm nhẹ theo thời gian trôi qua trên cache của `8.8.8.8` nếu có)*.
    - **Điểm khác nhau:**
      1. `Transaction ID` mang giá trị mới (`0x[...]` ở Step 3 so với `0x[...]` ở Step 2) do đây là một phiên truy vấn độc lập mới.
      2. Trên TCP, ngay trước DNS Header có thêm tiền tố **`2-byte Length` prefix** (`[...] bytes` cho Query và `[...] bytes` cho Response), điều không tồn tại trong gói UDP.
      3. *(Nếu có chênh lệch trường `OPT`/EDNS0 hoặc `TTL` thực tế trong file capture, TV1 ghi chú thêm tại đây)*.
  - **Kết luận về sự tách biệt tầng (*Layer Separation*):** Tầng Ứng dụng (`DNS`) định nghĩa định dạng thông điệp và ngữ nghĩa truy vấn hoàn toàn **độc lập** với tầng Giao vận bên dưới (`UDP` hay `TCP`). Việc thay đổi giao thức giao vận chỉ thay đổi cách đóng gói và vận chuyển (*connectionless datagram* vs. *connection-oriented byte stream* + *2-byte length framing*), không làm thay đổi bản chất câu hỏi và câu trả lời của tầng Ứng dụng.

---

## 4. Experiment 3 — UDP vs. TCP Side by Side (Step 2 vs. Step 3) *(6 điểm)*

### 4.1. Câu 3.1 — Bảng so sánh bắt buộc giữa Step 2 (UDP) và Step 3 (TCP)

- **Tóm tắt câu hỏi:** Điền bảng so sánh Step 2 (UDP) và Step 3 (TCP) gồm: số lượng gói tin, tổng số byte trên đường truyền, tổng số byte Header (UDP/TCP + IP), và thời gian từ gói đầu tiên tới khi nhận được câu trả lời.
- **Hướng dẫn tính toán chính xác từ `Package/dns_udp_tcp.pcapng`:**
  - *`Number of packets`:* Đếm tất cả các gói thuộc giao dịch Step 2 (`2` gói) và toàn bộ `tcp.stream eq <N>` của Step 3 (gồm Handshake + Query/Response + Teardown).
  - *`Total bytes on the wire`:* Cộng cột `Length` (Frame length on wire — đã gồm Ethernet 14B + IP + UDP/TCP + Payload) của tất cả các gói trong giao dịch đó.
  - *`Header bytes (UDP or TCP + IP)`:* Cộng `(IPv4 header length + UDP/TCP header length)` trên từng gói thuộc phiên. Lưu ý kiểm tra độ dài TCP header thực tế của từng gói trong TCP stream (gói `SYN` / `SYN-ACK` thường dài `32`–`40 bytes` do có TCP Options như MSS, SACK, Timestamps, Window Scale; các gói `ACK`/`PSH,ACK`/`FIN,ACK` thường dài `20` hoặc `32 bytes` nếu bật TCP Timestamps).
  - *`Time from first packet to answer`:*
    - Step 2 (UDP): `Timestamp(UDP Response) - Timestamp(UDP Query)`.
    - Step 3 (TCP): `Timestamp(TCP DNS Response) - Timestamp(TCP SYN đầu tiên)`.
- **Bảng so sánh UDP vs. TCP (Exp. 3 — Bảng bắt buộc):**

| Chỉ số so sánh | Step 2: DNS over UDP (`No. [...]–[...]`) | Step 3: DNS over TCP (`No. [...]–[...]`) | Chênh lệch (`TCP − UDP`) |
| :--- | :---: | :---: | :---: |
| **1. Number of packets** *(Số lượng gói tin)* | `[2]` gói | `[...]` gói | `+[...]` gói |
| **2. Total bytes on the wire** *(Tổng byte trên đường truyền)* | `[...]` bytes | `[...]` bytes | `+[...]` bytes *(gấp `[...]`x)* |
| **3. Header bytes (`UDP/TCP + IP`)** *(Tổng byte Header Giao vận + Mạng)* | `[...]` bytes *(VD: `2 × (8 + 20) = 56B`)* | `[...]` bytes *(ghi rõ từng gói: `...`)* | `+[...]` bytes |
| **4. Time from first packet to answer** *(Từ gói đầu tiên đến gói Answer)* | `[...]` ms (`[...] s`) | `[...]` ms (`[...] s`) | `+[...]` ms *(gấp `[...]`x)* |

---

### 4.2. Câu 3.2 — Phân tích chi phí (Overhead) của TCP so với UDP

- **Tóm tắt câu hỏi:** Phương thức nào tốn ít chi phí hơn và chênh lệch bao nhiêu? Giải thích phần gói tin, byte và thời gian phát sinh thêm của TCP đến từ đâu?
- **Khung trả lời:**
  - **Phương thức tiết kiệm hơn:** **DNS over UDP (Step 2)** tốn ít chi phí hơn đáng kể so với **DNS over TCP (Step 3)** — tiết kiệm được **`[...]` gói tin**, **`[...]` bytes trên đường truyền**, **`[...]` bytes header Giao vận+Mạng**, và nhanh hơn **`[...]` ms** để nhận được câu trả lời.
  - **Nguồn gốc chi phí phát sinh (*overhead*) của TCP:**
    1. **Gói tin phát sinh:** TCP cần thêm `3` gói cho **3-way handshake** (`SYN`, `SYN-ACK`, `ACK`) trước khi gửi DNS Query, các gói **`ACK` xác nhận** dữ liệu (nếu có), và `3`–`4` gói cho **connection teardown** (`FIN`, `ACK`) sau khi trao đổi xong.
    2. **Bytes phát sinh:** Ngoài phần payload DNS gần như tương đương, TCP tốn: (i) header **TCP tối thiểu 20 bytes** (so với **8 bytes** của UDP) cộng thêm **TCP Options** (MSS, Window Scale, SACK Permitted, Timestamps) trên các gói, (ii) **Ethernet + IPv4 header** lặp lại cho tất cả các gói điều khiển không mang dữ liệu (`SYN`, `ACK`, `FIN`), và (iii) **2-byte Length prefix** trước DNS message.
    3. **Thời gian phát sinh:** Với UDP, client chỉ tốn đúng **1 RTT** (*Round-Trip Time*) để gửi Query và nhận Response. Với TCP, client bắt buộc mất tối thiểu **1 RTT cho 3-way handshake** trước khi được phép gửi DNS Query, rồi mới thêm **1 RTT nữa** để nhận DNS Response — tức tổng thời gian đến khi có câu trả lời luôn từ **2 RTT trở lên**.

---

### 4.3. Câu 3.3 — Đầu ra người dùng & Vai trò *Transport Transparency*

- **Tóm tắt câu hỏi:** Người dùng có thấy khác biệt nào trong kết quả đầu ra của `nslookup` giữa Step 2 và Step 3 không? Điều này nói lên vai trò gì của tầng Giao vận?
- **Ảnh / Log đối chiếu:** Đối chiếu trực tiếp output Step 2 và Step 3 trong **Mục 1.2**.
- **Khung trả lời:**
  - **Quan sát từ output `nslookup`:** **Không có sự khác biệt** về mặt kết quả phân giải tên miền hiển thị cho người dùng — cả Step 2 (`UDP`) và Step 3 (`set vc` — `TCP`) đều in cùng thông tin máy chủ `8.8.8.8#53`, tên miền `tuoitre.vn` và danh sách địa chỉ IP `Address: [...]`.
  - **Vai trò của tầng Giao vận (*Transport Layer Transparency*):** Tầng Giao vận đóng vai trò cung cấp dịch vụ truyền dữ liệu đầu-cuối (*end-to-end delivery*) giữa các tiến trình ứng dụng nhưng **ẩn giấu hoàn toàn chi tiết cơ chế truyền tải** (bắt tay, đóng gói, đánh số thứ tự, xác nhận `ACK`, chia nhỏ luồng byte hay gửi datagram đơn lẻ) khỏi người dùng cuối và logic tầng Ứng dụng.

---

## 5. Experiment 4 — Truncated UDP Response and Automatic Fallback (Steps 4–5) *(6 điểm)*

*Display Filter gợi ý:* `dns.flags.truncated == 1`, `dns && ip.addr == <IP_root_server>`

### 5.1. Câu 4.1 — Step 4: Truy vấn Root Servers & Mã hóa tên miền gốc `"."`

- **Tóm tắt câu hỏi:** Ở Step 4, `Query Type` và `Query Name` nào được gửi để tìm danh sách root servers, và root name `"."` được mã hóa như thế nào trong gói tin? Bạn đã chọn root server nào và IP trả về cho nó là gì?
- **Packet `No.` tham chiếu:**
  - Truy vấn danh sách Root Servers (`.`): Query `No. [...]` · Response `No. [...]`
  - Truy vấn IP của Root Server đã chọn (`a.root-servers.net` hoặc `[...]`): Query `No. [...]` · Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 4.1 - Root Query Encoding & Selected Root Server IP](../screenshots/part1/exp4_1_root_query_encoding.png)`
  > **`[Khoanh đỏ trên ảnh: Name: <Root> và Type: NS ở Packet Details, byte 00 (null label) ở Packet Bytes pane; kèm gói Response A record hiển thị IP của root server đã chọn]`**
- **Khung trả lời:**
  - **Truy vấn tìm Root Servers:** `Query Name = <Root>` (ký hiệu `.`), `Query Type = NS` (*Name Server*), `Class = IN`.
  - **Cách mã hóa root name `"."`:** Trong hệ thống DNS, root là gốc của cây phân cấp và không có ký tự nhãn nào, do đó trong Packet Bytes pane tên miền `"."` được mã hóa chỉ bằng **1 byte duy nhất `0x00`** (nhãn độ dài bằng 0 — *zero-length null label*).
  - **Root Server đã chọn:** Tên miền **`[a.root-servers.net]`** → Địa chỉ IPv4 trả về là **`[198.41.0.4]`** *(và IPv6 nếu có: `[...]`)*.

---

### 5.2. Câu 4.2 — Step 5: Chuỗi 5 giai đoạn Fallback (`UDP → TC=1 → TCP Handshake → TCP Query → TCP Response`)

- **Tóm tắt câu hỏi:** Ở Step 5, tìm chuỗi: `UDP query → UDP response → TCP handshake → TCP query → TCP response`. Ghi rõ số packet `No.` và timestamp của từng gói.
- **Display Filter:** `ip.addr == <IP_root_server> && (dns || tcp.port == 53)`
- **Ảnh minh chứng:**
  `![Exp 4.2 - Step 5 Automatic TCP Fallback Sequence](../screenshots/part1/exp4_2_fallback_sequence.png)`
  > **`[Khoanh đỏ trên ảnh: Cột No., cột Time, Protocol và Info của toàn bộ chuỗi từ UDP Query -> UDP Response [Truncated] -> TCP Handshake -> TCP Query -> TCP Response]`**
- **Bảng chuỗi 5 bước Fallback kèm Packet `No.` & Timestamp (Exp. 4):**
  *(Lưu ý: Nếu ở Step 5 bạn chạy `tuoitre.vn` 2 lần — lần đầu bình thường và lần hai sau `set debug` — hãy chọn **1 lần chạy hoàn chỉnh, nhất quán** cho toàn bộ Exp. 4 & Exp. 5 và ghi chú rõ là lần chạy nào).*

| Giai đoạn trong chuỗi Fallback | Gói tin chi tiết | Packet `No.` | Hướng truyền | Timestamp (s) | Ghi chú / Cờ chính |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **Bước 1: UDP Query** | DNS Query over UDP | `[...]` | Client → Root IP | `[...]` | `tuoitre.vn`, `Type A`, `RD=[...]` |
| **Bước 2: UDP Response** | DNS Response over UDP (`TC=1`) | `[...]` | Root IP → Client | `[...]` | `TC = 1` *(Truncated)*, `UDP Len = [...]` |
| **Bước 3: TCP Handshake** | `SYN` | `[...]` | Client → Root IP | `[...]` | Bắt đầu fallback sang TCP |
| | `SYN-ACK` | `[...]` | Root IP → Client | `[...]` | Chấp nhận kết nối TCP port `53` |
| | `ACK` | `[...]` | Client → Root IP | `[...]` | Hoàn tất bắt tay 3 bước |
| **Bước 4: TCP Query** | DNS Query over TCP | `[...]` | Client → Root IP | `[...]` | `2-byte Length = [...]`, `tuoitre.vn` |
| **Bước 5: TCP Response** | DNS Response over TCP | `[...]` | Root IP → Client | `[...]` | `2-byte Length = [...]`, `TC = 0` *(đầy đủ)* |

---

### 5.3. Câu 4.3 — Giá trị `TC`, `AA`, `RA` & So sánh kích thước/bản ghi giữa UDP Response và TCP Response

- **Tóm tắt câu hỏi:** Trong gói **UDP Response** từ root server, giá trị của `TC`, `AA` và `RA` là gì? So sánh `UDP Length` (hoặc kích thước DNS message) và số lượng bản ghi (`Answer / Authority / Additional RRs`) giữa gói UDP Response và gói TCP Response ngay sau đó.
- **Packet `No.` tham chiếu:** UDP Response `No. [...]` · TCP Response `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 4.3 - Truncated UDP vs Full TCP Response](../screenshots/part1/exp4_3_tc_aa_ra_compare.png)`
  > **`[Khoanh đỏ trên ảnh: Bit cờ TC=1, AA=0, RA=0 và bộ đếm RRs trong UDP Response; đối chiếu với TC=0 và bộ đếm RRs đầy đủ trong TCP Response]`**
- **Bảng đối chiếu UDP Response vs. TCP Response (Step 5):**

| Thuộc tính kiểm tra | UDP Response (`No. [...]`) | TCP Response (`No. [...]`) | Nhận xét |
| :--- | :---: | :---: | :--- |
| **Cờ `TC` *(Truncated)*** | `1` *(Truncated)* | `0` *(Not truncated)* | UDP bị cắt nên phải chuyển sang TCP để lấy bản đầy đủ |
| **Cờ `AA` *(Authoritative Answer)*** | `0` | `0` | Root server không có thẩm quyền trực tiếp cho `tuoitre.vn` |
| **Cờ `RA` *(Recursion Available)*** | `0` | `0` | Root server không hỗ trợ truy vấn đệ quy |
| **Kích thước thông điệp** | `UDP Length = [...] B` *(DNS payload = `[...] B`)* | `TCP 2-byte Length = [...] B` *(DNS payload)* | TCP payload vượt xa ngưỡng `512 bytes` của UDP chuẩn |
| **`Answer RRs`** | `[0]` | `[0]` | Đều không có câu trả lời trực tiếp cho `tuoitre.vn` |
| **`Authority RRs`** | `[...]` | `[...]` | *(Ghi số lượng thực tế trong mỗi gói)* |
| **`Additional RRs`** | `[...]` | `[...]` | *(Ghi số lượng thực tế trong mỗi gói)* |

---

### 5.4. Câu 4.4 — Phân biệt Recursive Resolution (Step 2) vs. Iterative Resolution (Step 5)

- **Tóm tắt câu hỏi:** `8.8.8.8` trả lời Step 2 bằng địa chỉ IP của `tuoitre.vn`, nhưng root server trả lời Step 5 bằng một *referral*. Dựa vào hai cờ `RD` và `RA`, giải thích sự khác biệt giữa **recursive resolution** và **iterative resolution**.
- **Khung trả lời:**
  - **Recursive Resolution (Step 2 — `8.8.8.8`):**
    - Client gửi Query với **`RD = 1`** (*Recursion Desired*) yêu cầu server tự đi tìm kết quả cuối cùng.
    - Máy chủ `8.8.8.8` là một *Recursive Resolver* nên phản hồi với **`RA = 1`** (*Recursion Available*): nó tự mình đi hỏi lần lượt từ Root Server → `.vn` TLD Server → Authoritative Server của `tuoitre.vn`, sau đó trả thẳng IP của `tuoitre.vn` về cho client trong phần `Answers`.
  - **Iterative Resolution / Referral (Step 5 — Root Server `[...]`):**
    - Dù `nslookup` vẫn gửi **`RD = 1`** (hoặc `0`), Root Server phản hồi với **`RA = 0`** (*Recursion NOT Available*) vì Root Name Server chỉ phục vụ truy vấn lặp (*iterative*), không làm nhiệm vụ đi hỏi hộ client.
    - Do không có thẩm quyền cho tên miền `tuoitre.vn` (`AA = 0`), Root Server không trả IP mà trả về một **referral** — tức chỉ đường cho client biết danh sách Name Server quản lý vùng con tiếp theo (`.vn`) để client tự đi hỏi tiếp.

---

### 5.5. Câu 4.5 — So sánh Forced TCP (Step 3) vs. Automatic Fallback (Step 5) & Độ trễ phát sinh

- **Tóm tắt câu hỏi:** Ở Step 3 bạn chủ động ép dùng TCP; ở Step 5 `nslookup` tự chuyển sang TCP. Ai là bên quyết định dùng TCP trong mỗi trường hợp, và tác nhân nào đã kích hoạt nó? Cơ chế fallback ở Step 5 tốn thêm bao nhiêu thời gian so với Step 3?
- **Khung trả lời:**
  - **So sánh tác nhân quyết định & kích hoạt:**
    - **Step 3 (Forced TCP — `set vc`):** **Người dùng / Client** chủ động quyết định ngay từ đầu thông qua cấu hình `set vc` (*virtual circuit*), khiến `nslookup` mở thẳng kết nối TCP và không thử UDP trước.
    - **Step 5 (Automatic Fallback):** **Server kích hoạt gián tiếp và Client thực hiện chuyển đổi** — client mặc định vẫn gửi truy vấn UDP trước, nhưng vì kích thước bản tin referral vượt giới hạn UDP nên **Root Server** cắt gói và bật cờ **`TC = 1`**; khi nhận được tín hiệu `TC = 1` này, **Client (`nslookup`)** tự động quyết định khởi tạo kết nối TCP để gửi lại đúng truy vấn đó (`;; Truncated, retrying in TCP mode.`).
  - **Tính toán thời gian trễ phát sinh thêm của cơ chế fallback (Step 5 vs. Step 3):**
    - *Tổng thời gian hoàn tất của Step 5 (từ UDP Query đầu tiên đến TCP Response cuối):*
      `T_Step5 = Timestamp(TCP Response No.[...]) - Timestamp(UDP Query No.[...]) = [...] ms`
    - *Phần thời gian lãng phí cho lượt thử UDP thất bại trước khi bắt đầu TCP Handshake:*
      `T_wasted_UDP = Timestamp(TCP SYN No.[...]) - Timestamp(UDP Query No.[...]) = [...] ms` *(~ 1 RTT thử UDP bị cắt + thời gian xử lý tại client)*.
    - *So sánh tổng thời gian tới câu trả lời giữa Step 5 và Step 3:*
      `ΔT = T_Step5 ([...] ms) - T_Step3 ([...] ms) = [...] ms` *(ghi rõ số liệu thực tế và lưu ý rằng đường tới Root Server `[...]` có thể có RTT địa lý khác với `8.8.8.8`, đồng thời Step 5 luôn gánh thêm ít nhất 1 vòng `UDP Query → UDP TC=1` so với ép TCP trực tiếp)*.

---

## 6. Experiment 5 — Why Was the Reply Too Large? (`set debug`) *(4 điểm)*

### 6.1. Câu 5.1 — Tại sao `nslookup` in `"No answer"` dù Root Server đã trả lời thành công?

- **Tóm tắt câu hỏi:** Tại sao `nslookup` in `"*** Can't find tuoitre.vn: No answer"` mặc dù root server đã phản hồi (`NOERROR`)? Số lượng `Answer`, `Authority` và `Additional` records là bao nhiêu?
- **Khung trả lời:**
  - **Nguyên nhân:** Trạng thái phản hồi là **`NOERROR`** (tên miền không bị báo lỗi `NXDOMAIN`), nhưng trường **`Answer RRs = 0`** — tức Root Server không cung cấp bất kỳ bản ghi `A` nào chứa IP của `tuoitre.vn`, mà chỉ trả về bản tin giới thiệu (*referral*) trỏ xuống các máy chủ quản lý miền `.vn`. Khi nhận phản hồi không có phần `Answers` cho bản ghi `A` đang hỏi, `nslookup` báo `*** Can't find tuoitre.vn: No answer`.
  - **Số lượng bản ghi đọc từ `set debug` / gói TCP Response (`No. [...]`):**
    - `Questions`: **`1`**
    - `Answer RRs`: **`0`**
    - `Authority RRs`: **`[...]`**
    - `Additional RRs`: **`[...]`**

---

### 6.2. Câu 5.2 — Zone ủy quyền, Các loại Resource Record & Vai trò của Glue Records

- **Tóm tắt câu hỏi:** Phần `Authority` chuyển hướng bạn tới zone nào? Những loại Resource Record nào xuất hiện trong `Authority` và `Additional` (ví dụ `NS`, `A`, `AAAA`) và ý nghĩa của từng loại? Tại sao các bản ghi `Additional` (*glue records*) lại cần thiết?
- **Ảnh minh chứng:**
  `![Exp 5.2 - Authority NS & Additional Glue Records](../screenshots/part1/exp5_2_referral_glue.png)`
  > **`[Khoanh đỏ trên ảnh: Khối Authoritative nameservers (zone vn, Type: NS) và khối Additional records (Type: A / AAAA glue records) trong gói TCP Response]`**
- **Bảng tổng hợp Referral & Glue Records (Exp. 5 — từ gói TCP Response / `set debug`):**

| Phần (Section) | `Name` (Zone / Nameserver) | `Type` | `Class` | `TTL` (s) | `Data / Address` | Số lượng |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **`Authority`** | `vn` | `NS` | `IN` | `[...]` | `[vd: a.dns.vn, b.dns.vn, ...]` | `[...]` |
| **`Additional`** | `[vd: a.dns.vn, ...]` | `A` | `IN` | `[...]` | `[IPv4 ...]` | `[...]` |
| **`Additional`** | `[vd: a.dns.vn, ...]` | `AAAA` | `IN` | `[...]` | `[IPv6 ...]` | `[...]` |
| *(Tổng cộng)* | — | — | — | — | — | **`[...] RRs`** |

- **Khung trả lời:**
  - **Zone được chuyển hướng (*referral*):** Phần `Authority` chuyển hướng tới TLD zone **`vn`** (`.vn`).
  - **Các loại RR xuất hiện & ý nghĩa:**
    - **`NS` (*Name Server*)** trong `Authority`: Khai báo tên miền của các máy chủ DNS có thẩm quyền quản lý vùng `.vn`.
    - **`A` (*IPv4 Address*)** trong `Additional`: Cung cấp địa chỉ IPv4 32-bit của các máy chủ tên miền `.vn` nêu ở trên.
    - **`AAAA` (*IPv6 Address*)** trong `Additional`: Cung cấp địa chỉ IPv6 128-bit của các máy chủ tên miền `.vn` nêu ở trên.
  - **Tại sao *Glue Records* (`Additional`) lại bắt buộc cần thiết:**
    - Quan sát tên các Name Server quản lý `.vn` (ví dụ `*.dns.vn`) đều **nằm chính bên trong vùng `.vn`** (*in-bailiwick nameservers*). Nếu Root Server chỉ trả về tên miền `a.dns.vn` mà không đính kèm địa chỉ IP (`A`/`AAAA`) của nó ở phần `Additional`, client sẽ rơi vào **vòng lặp phụ thuộc (*chicken-and-egg deadlock*)**: muốn hỏi `.vn` thì cần IP của `a.dns.vn`, nhưng muốn phân giải `a.dns.vn` lại phải hỏi chính máy chủ quản lý `.vn`! Các *glue records* phá vỡ vòng lặp này bằng cách cấp sẵn IP để client liên hệ trực tiếp được ngay.

---

### 6.3. Câu 5.3 — Giải thích tại sao gói trả lời vượt quá giới hạn `512-byte` UDP

- **Tóm tắt câu hỏi:** Dùng số lượng và kích thước các bản ghi referral/glue trên để giải thích tại sao bản tin trả lời vượt ngưỡng `512-byte` của UDP, trong khi câu trả lời từ `8.8.8.8` ở Step 2 lại không vượt quá.
- **Khung trả lời:**
  - Theo **RFC 1035**, kích thước tối đa truyền thống của một bản tin DNS over UDP (khi không dùng/không thỏa thuận EDNS0 lớn hơn) là **`512 bytes`**.
  - **Ở Step 5 (TCP Response `No. [...]`):** Tổng kích thước bản tin DNS đầy đủ là **`[...] bytes`** (`2-byte Length` prefix), lớn hơn ngưỡng **`512 bytes`** tới `[...]` bytes. Nguyên nhân là do gói referral phải mang đồng thời **`[...]` bản ghi `NS`** trong `Authority` cộng thêm **`[...]` bản ghi `A` và `AAAA` glue records** trong `Additional` (mỗi bản ghi RR dù có dùng cơ chế nén tên miền *DNS name compression* vẫn tiêu tốn khoảng `16–28 bytes` cho phần header RR + RDATA 4B IPv4 / 16B IPv6 / tên NS). Khi cộng dồn cả phần `Header (12B)` + `Question` + `[...]` bản ghi, tổng dung lượng vượt quá `512 bytes`, buộc Root Server cắt bớt bản tin UDP và đặt `TC = 1`.
  - **Ở Step 2 (`8.8.8.8` UDP Response `No. [...]`):** Vì `8.8.8.8` là *recursive resolver*, nó đã làm xong toàn bộ quá trình đi hỏi hộ và **chỉ trả về đúng `[...]` bản ghi `A`** trong phần `Answers` (không cần gửi danh sách `NS` và hàng loạt `A/AAAA` glue records của TLD). Nhờ đó kích thước DNS payload chỉ dài **`[...] bytes`**, gọn nhẹ nằm hoàn toàn dưới ngưỡng `512 bytes`.

---

### 6.4. Câu 5.4 — Thảo luận bảo mật: DNS over TCP vs. DoT & DoH

- **Tóm tắt câu hỏi:** Wireshark đọc được rõ mọi tên miền bạn truy vấn trên cả UDP và TCP. Vậy DNS over TCP có riêng tư (*more private*) hơn DNS over UDP không? **DNS over TLS (DoT)** và **DNS over HTTPS (DoH)** khắc phục điều này như thế nào, và chúng sử dụng những cổng nào?
- **Khung trả lời:**
  - **DNS over TCP có bảo mật/riêng tư hơn DNS over UDP không?** **Không.** Cả DNS over UDP và DNS over TCP truyền thống (cổng `53`) đều truyền dữ liệu hoàn toàn ở dạng **văn bản thuần (*plaintext*)**, không mã hóa và không xác thực. Bất kỳ thiết bị trung gian hoặc kẻ nghe lén (*eavesdropper*) nào bắt được gói tin đều có thể đọc rõ tên miền truy vấn (`tuoitre.vn`), địa chỉ IP trả về, thậm chí giả mạo phản hồi (*DNS spoofing/hijacking*).
  - **Cách DoT và DoH giải quyết vấn đề riêng tư:**
    - **DNS over TLS (DoT — RFC 7858):** Bọc toàn bộ bản tin DNS (có 2-byte length prefix như DNS over TCP) vào bên trong một phiên kết nối mã hóa **TLS** trên nền TCP, sử dụng cổng riêng **`853`**. Dữ liệu truy vấn và phản hồi được mã hóa đầu-cuối tới resolver và xác thực danh tính server qua chứng chỉ số TLS, ngăn nghe lén và sửa đổi gói tin. *(Lưu ý: vì dùng cổng riêng `853`, firewall vẫn có thể nhận diện và chặn riêng lưu lượng DoT).*
    - **DNS over HTTPS (DoH — RFC 8484):** Đóng gói bản tin DNS (định dạng wire-format hoặc JSON) vào các yêu cầu HTTP (`GET`/`POST`) chạy bên trong đường hầm mã hóa **HTTPS (HTTP over TLS)** trên cổng **`443`**. Ngoài việc mã hóa và xác thực tương tự DoT, DoH còn hòa lẫn lưu lượng DNS vào lưu lượng web HTTPS thông thường trên cổng `443`, khiến việc kiểm duyệt hoặc phân tích lưu lượng (*traffic analysis / blocking*) trở nên khó khăn hơn nhiều.
