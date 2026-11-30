# Part 2: SMTP Protocol Analysis *(27 điểm + Chủ trì Biên tập PDF 10 điểm)*

- **Phụ trách:** Thành viên 2 (`part2-smtp`)
- **File capture tham chiếu:** `smtp-2026.pcapng` *(file đề bài cung cấp sẵn tại thư mục gốc)*
- **Thư mục ảnh minh chứng:** `docs/screenshots/part2/`
- **Mục tiêu thực nghiệm:** Phân tích toàn bộ một phiên giao dịch SMTP thực tế đã bắt sẵn trong `smtp-2026.pcapng` gồm: thiết lập kết nối & cổng dịch vụ, đối chiếu TCP Sequence/Acknowledgment numbers, bóc tách hội thoại lệnh/phản hồi SMTP (*Envelope* vs. *Message Header*, dấu kết thúc thư, tái lắp ráp IMF), phân tích gói *Retransmission* / *Duplicate ACK* và quá trình đóng kết nối.

---

> [!CAUTION]
> ## ⚠️ LƯU Ý BẮT BUỘC TRƯỚC KHI ĐIỀN
> 1. **Thiết lập Wireshark bắt buộc:** Trước khi đọc bất kỳ số Sequence / ACK nào trong `smtp-2026.pcapng`, phải vào **`Edit → Preferences → Protocols → TCP`** và **tick bật cả 2 tùy chọn**:
>    - ✅ **`Analyze TCP sequence numbers`**
>    - ✅ **`Relative sequence numbers`**
> 2. **KHÔNG copy `smtp-2026.pcapng` vào thư mục `Package/`:** Đề bài quy định `smtp-2026.pcapng` là file có sẵn nên **không nộp lại**. Thư mục `Package/` chỉ được phép chứa `dns_udp_tcp.pcapng` và `traceroute.pcapng`.
> 3. **Dùng đúng cột `No.` của `smtp-2026.pcapng`:** Không lọc rồi export ra file khác làm thay đổi số `No.` gốc của gói tin.
> 4. **Quy tắc ảnh chụp (0 điểm nếu thiếu):** Mọi ảnh chụp đưa vào báo cáo **bắt buộc phải khoanh đỏ / mũi tên / highlight** trực tiếp vào trường dữ liệu trả lời câu hỏi. Ảnh trơn không đánh dấu không được tính điểm bằng chứng.

---

## 1. Experiment 6 — Connection & Ports *(6 điểm)*

*Display Filter gợi ý:* Xóa filter (hiển thị toàn bộ) hoặc lọc `smtp`

### 1.1. Câu 6.1 — Cổng dịch vụ SMTP, Cổng Client & Giao thức giao vận

- **Tóm tắt câu hỏi:** SMTP server chạy trên cổng nào và client sử dụng cổng nào? SMTP chạy trên nền giao thức giao vận nào, và tại sao SMTP cần giao thức đó?
- **Packet `No.` tham chiếu:** `No. [1]` (hoặc các gói trong phiên TCP)
- **Ảnh minh chứng:**
  `![Exp 6.1 - SMTP Server & Client Ports](../screenshots/part2/exp6_1_ports_tcp.png)`
  > **`[Khoanh đỏ trên ảnh: Nhánh Transmission Control Protocol thể hiện Source Port (client) và Destination Port: 25 (server)]`**
- **Khung trả lời:**
  - **Cổng sử dụng:**
    - **SMTP Server Port:** **`25`** (*well-known port* chuẩn của dịch vụ SMTP).
    - **SMTP Client Port:** **`[...]`** *(ephemeral port do hệ điều hành máy client cấp phát)*.
    - *(Ghi rõ IP Client: `[...]` và IP Server: `[...]`)*.
  - **Giao thức giao vận & Lý do bắt buộc:** SMTP chạy trên nền **TCP** (*Transmission Control Protocol*). SMTP bắt buộc dùng TCP vì giao thức gửi thư điện tử trao đổi chuỗi lệnh điều khiển theo trình tự chặt chẽ và truyền tải nội dung thư văn bản/tệp đính kèm cần độ tin cậy tuyệt đối — TCP đảm bảo dữ liệu **không bị mất mát, không trùng lặp, không lỗi hỏng và đến đúng thứ tự** (*reliable, ordered byte-stream delivery*), điều mà UDP không cung cấp.

---

### 1.2. Câu 6.2 — Gói yêu cầu kết nối, 3-Way Handshake & Giá trị `MSS`

- **Tóm tắt câu hỏi:** Gói nào đại diện cho yêu cầu kết nối từ client (*"telnet request"*)? Cờ TCP nào đánh dấu sự bắt đầu kết nối? Cho biết số packet `No.` của quá trình bắt tay 3 bước (*three-way handshake*) và giá trị **`MSS`** (*Maximum Segment Size*) được quảng bá bởi mỗi bên.
- **Packet `No.` tham chiếu:** `SYN` `No. [...]` · `SYN-ACK` `No. [...]` · `ACK` `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 6.2 - TCP 3-Way Handshake & MSS](../screenshots/part2/exp6_2_handshake_mss.png)`
  > **`[Khoanh đỏ trên ảnh: Cờ Syn: Set và trường Maximum segment size trong nhánh TCP Options của cả gói SYN (client) và gói SYN-ACK (server)]`**
- **Bảng 3-Way Handshake & MSS (Exp. 6):**

| Bước Handshake | Packet `No.` | Hướng truyền | Cờ TCP (`Flags`) | `Seq` (Relative) | `Ack` (Relative) | `MSS` quảng bá (bytes) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| **1. `SYN` ("telnet request")** | `[1]` | Client → Server (`:25`) | `[SYN]` | `0` | `0` *(chưa đặt)* | `[...]` bytes |
| **2. `SYN-ACK`** | `[2]` | Server (`:25`) → Client | `[SYN, ACK]` | `0` | `1` | `[...]` bytes |
| **3. `ACK`** | `[3]` | Client → Server (`:25`) | `[ACK]` | `1` | `1` | *(Không mang MSS option)* |

- **Khung trả lời:**
  - Gói tin đại diện cho yêu cầu mở kết nối từ client (*"telnet request"*) là **gói `No. [...]`**, được đánh dấu bởi cờ **`SYN`** (`Synchronize`, bit `Syn = 1`) trong TCP header.
  - Quá trình bắt tay 3 bước gồm các gói `No. [...]` (`SYN`), `No. [...]` (`SYN, ACK`), và `No. [...]` (`ACK`).
  - Giá trị **MSS** quảng bá: Client quảng bá **`MSS = [...] bytes`** (ở gói `No. [...]`); Server quảng bá **`MSS = [...] bytes`** (ở gói `No. [...]`).

---

### 1.3. Câu 6.3 — Gói phản hồi `220` & Bên mở lời đầu tiên ở tầng Ứng dụng

- **Tóm tắt câu hỏi:** Gói nào chứa mã phản hồi **`220`** từ server? Trong giao thức SMTP, bên nào gửi thông điệp tầng ứng dụng đầu tiên: client hay server?
- **Packet `No.` tham chiếu:** `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 6.3 - SMTP 220 Service Ready Banner](../screenshots/part2/exp6_3_smtp_220.png)`
  > **`[Khoanh đỏ trên ảnh: Cột No., dòng Simple Mail Transfer Protocol hiển thị Response code: 220 (Service ready) từ Server gửi về Client ngay sau 3-way handshake]`**
- **Khung trả lời:**
  - Gói tin chứa mã phản hồi **`220`** từ server là **gói `No. [...]`** (`Response parameter: [...]`).
  - **Bên gửi thông điệp ứng dụng đầu tiên:** Trong SMTP, **Server** là bên chủ động gửi thông điệp tầng ứng dụng đầu tiên (chuỗi banner chào mừng `220 ... Service ready`) ngay sau khi 3-way handshake kết thúc, báo hiệu máy chủ đã sẵn sàng tiếp nhận lệnh từ client *(ngược với HTTP nơi client gửi `GET` trước)*.

---

## 2. Experiment 7 — Sequence & Acknowledgment Numbers *(6 điểm)*

### 2.1. Câu 7.1 — Gói `ACK` đầu tiên cho phản hồi `220` & So sánh với Payload Length

- **Tóm tắt câu hỏi:** Ở gói tin nào client xác nhận (`ACK`) lần đầu tiên cho phản hồi `220` của server, và số **`Acknowledgment number (relative)`** của nó là bao nhiêu? So sánh số `ACK` này với `TCP payload length` của gói `220`.
- **Packet `No.` tham chiếu:** Gói `220` `No. [...]` · Gói client `ACK` `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 7.1 - ACK for 220 Reply & Payload Length](../screenshots/part2/exp7_1_ack_220.png)`
  > **`[Khoanh đỏ trên ảnh: TCP Segment Len của gói 220 và Acknowledgment number (relative) + Sequence number (relative) của gói client ACK đầu tiên]`**
- **Khung trả lời:**
  - Client xác nhận lần đầu cho phản hồi `220` tại **gói `No. [...]`**, với giá trị **`Acknowledgment number (relative) = [...]`**.
  - Gói `220` (`No. [...]`) có độ dài dữ liệu TCP (`TCP Segment Len` / `payload length`) là **`[...] bytes`**.
  - **So sánh:** Số `ACK` (`[...]`) **lớn hơn đúng `1` byte** so với độ dài payload của gói `220` (`[...] bytes`), tức là `ACK = Payload_Len(220) + 1`.

---

### 2.2. Câu 7.2 — Giải thích 1 byte tiêu tốn cho `SYN` ở cả hai chiều

- **Tóm tắt câu hỏi:** Số `ACK` lớn hơn độ dài payload của gói `220` đúng 1 byte, chứng tỏ client đã nhận được một "byte" trước gói `220` — byte đó đến từ đâu? Tương tự, `Sequence number` của gói client `ACK` đó bằng `1`: vậy trước đó client đã gửi gì để tiêu tốn sequence number `0`?
- **Khung trả lời:**
  - **1 byte trước gói `220` (phía Server → Client):** Trong giao thức TCP, **cờ `SYN` tiêu tốn 1 đơn vị không gian Sequence Number** (mặc dù gói `SYN-ACK` không mang payload tầng ứng dụng). Ở bước bắt tay thứ 2 (`No. [...]`), Server gửi `SYN-ACK` với `Seq = 0`, tiêu tốn vị trí sequence `0` cho bit cờ `SYN`. Do đó, byte dữ liệu đầu tiên của thông điệp `220` (gói `No. [...]`) bắt đầu tại **`Seq = 1`**, kết thúc ở `[...]`, nên tổng số thứ tự tích lũy đến hết gói `220` là `1 + Payload_Len(220)`, khiến Client trả về `ACK = 1 + Payload_Len(220)`.
  - **`Sequence number = 1` ở gói `ACK` của Client (phía Client → Server):** Tương tự, ở bước bắt tay đầu tiên (`No. [...]`), **Client đã gửi gói `SYN`** với `Seq = 0` để mở kết nối. Bit cờ `SYN` này tiêu tốn sequence number `0`, nên gói `ACK` kế tiếp ở bước 3 (`No. [...]`) mang `Seq = 1` (và vì gói `ACK` thuần túy không mang payload nên vẫn giữ `Seq = 1` cho đến khi client gửi lệnh đầu tiên).

---

### 2.3. Câu 7.3 — Kiểm chứng công thức `Next Sequence Number = Sequence Number + Payload Length` cho `HELO` và `250`

- **Tóm tắt câu hỏi:** Đối với lệnh **`HELO`** (client → server) và phản hồi **`250`** của server (server → client), hãy chứng minh bằng số liệu cụ thể công thức **`next sequence number = sequence number + payload length`** theo cả hai chiều.
- **Packet `No.` tham chiếu:** Gói `HELO` `No. [...]` · Gói `250` `No. [...]` (và các gói `ACK` tương ứng)
- **Ảnh minh chứng:**
  `![Exp 7.3 - Next Sequence Number Verification for HELO & 250](../screenshots/part2/exp7_3_helo_250_seq.png)`
  > **`[Khoanh đỏ trên ảnh: Sequence number, Next sequence number, TCP Segment Len ở gói HELO và gói 250, cùng Acknowledgment number tương ứng của phía đối diện]`**
- **Bảng đối chiếu `Seq`, `Payload Len`, `Next Seq`, `ACK` cho gói `220`, `HELO`, `250` (Exp. 7):**

| Thông điệp / Sự kiện | Packet `No.` | Hướng truyền | `Seq` (relative) | `Payload Len` (`TCP Segment Len`) | `Next Seq = Seq + Len` | `ACK` đáp trả từ bên kia (Packet `No.`) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| **Server gửi `220 ...`** | `[...]` | Server → Client | `[1]` | `[...]` B | `[...]` | `Ack = [...]` *(tại `No. [...]`)* |
| **Client `ACK` cho `220`** | `[...]` | Client → Server | `[1]` | `0` B | `[1]` | — |
| **Client gửi `HELO ...`** | `[...]` | Client → Server | `[...]` | `[...]` B | `[...]` | `Ack = [...]` *(tại `No. [...]`)* |
| **Server gửi `250 ...`** | `[...]` | Server → Client | `[...]` | `[...]` B | `[...]` | `Ack = [...]` *(tại `No. [...]`)* |

- **Khung kiểm chứng phép tính theo 2 chiều:**
  - **Chiều Client → Server (Lệnh `HELO`, gói `No. [...]`):**
    - `Sequence number = [...]`, `Payload length = [...] bytes`.
    - Tính toán: `Next sequence number = [...] + [...] = [...]` → Khớp chính xác với `[Next sequence number: ...]` trong Wireshark và bằng đúng giá trị `Acknowledgment number = [...]` mà Server gửi lại ở gói `No. [...]` (và `Seq` của gói dữ liệu tiếp theo do Client gửi).
  - **Chiều Server → Client (Phản hồi `250`, gói `No. [...]`):**
    - `Sequence number = [...]`, `Payload length = [...] bytes`.
    - Tính toán: `Next sequence number = [...] + [...] = [...]` → Khớp chính xác với `[Next sequence number: ...]` trong Wireshark và bằng đúng giá trị `Acknowledgment number = [...]` mà Client xác nhận ở gói `No. [...]`.

---

## 3. Experiment 8 — The SMTP Dialogue *(9 điểm)*

*Display Filter gợi ý:* `tcp.len > 0`, `smtp.req.command`, `smtp.response.code`, `imf`, và chuột phải chọn `Follow → TCP Stream`

### 3.1. Câu 8.1 — Đếm gói `tcp.len > 0`, Bảng hội thoại Client–Server & Ý nghĩa các nhóm mã phản hồi

- **Tóm tắt câu hỏi:** Áp dụng bộ lọc `tcp.len > 0`: có bao nhiêu gói tin được hiển thị? Liệt kê toàn bộ lệnh của client và mã phản hồi của server theo đúng thứ tự thời gian. Giải thích ý nghĩa các nhóm mã phản hồi **`2xx`**, **`3xx`**, **`4xx` / `5xx`**.
- **Display Filter:** `tcp.len > 0`
- **Tổng số gói hiển thị (`Displayed`):** **`[...]` packets**
- **Ảnh minh chứng:**
  `![Exp 8.1 - Display Filter tcp.len > 0 & Packet Count](../screenshots/part2/exp8_1_tcp_len_dialogue.png)`
  > **`[Khoanh đỏ trên ảnh: Thanh filter tcp.len > 0, danh sách các gói lệnh/phản hồi và thanh trạng thái góc dưới hiển thị Displayed: <số gói>]`**
- **Bảng hội thoại lệnh Client & mã phản hồi Server cho toàn bộ gói `tcp.len > 0` (Exp. 8 — Bảng bắt buộc):**
  *(TV2 điền đủ **tất cả** các gói hiển thị khi lọc `tcp.len > 0`, không bỏ sót bất kỳ gói nào kể cả các segment dữ liệu thư và gói retransmission nếu có `tcp.len > 0`)*

| STT | Packet `No.` | Hướng truyền | Giao thức / Loại gói (Wireshark) | Lệnh Client / Mã phản hồi Server | `TCP Len` (bytes) | Tóm tắt nội dung / Tham số chính |
| :-: | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | `[...]` | Server → Client | `SMTP` | **`220`** | `[...]` | `[Service ready banner ...]` |
| 2 | `[...]` | Client → Server | `SMTP` | **`HELO ...`** | `[...]` | `[...]` |
| 3 | `[...]` | Server → Client | `SMTP` | **`250`** | `[...]` | `[...]` |
| 4 | `[...]` | Client → Server | `SMTP` | **`MAIL FROM:...`** | `[...]` | `[...]` |
| 5 | `[...]` | Server → Client | `SMTP` | **`250`** | `[...]` | `[...]` |
| 6 | `[...]` | Client → Server | `SMTP` | **`RCPT TO:...`** | `[...]` | `[...]` |
| 7 | `[...]` | Server → Client | `SMTP` | **`250`** | `[...]` | `[...]` |
| 8 | `[...]` | Client → Server | `SMTP` | **`DATA`** | `[...]` | `[Yêu cầu bắt đầu truyền nội dung thư]` |
| 9 | `[...]` | Server → Client | `SMTP` | **`354`** | `[...]` | `[Start mail input; end with <CRLF>.<CRLF>]` |
| 10 | `[...]` | Client → Server | `SMTP` *(DATA fragment)* | `[Nội dung thư phần 1 ...]` | `[...]` | `[...]` |
| ... | *(thêm đủ tất cả các dòng ứng với mọi gói `tcp.len > 0`)* | | | | | |
| ... | `[...]` | Client → Server | `SMTP / IMF` | `[Phần cuối + dấu kết thúc .]` | `[...]` | `[...]` |
| ... | `[...]` | Server → Client | `SMTP` | **`250`** | `[...]` | `[OK / Message accepted for delivery]` |
| ... | `[...]` | Client → Server | `SMTP` | **`QUIT`** | `[...]` | `[Yêu cầu kết thúc phiên SMTP]` |
| ... | `[...]` | Server → Client | `SMTP` | **`221`** | `[...]` | `[Closing transmission channel / Bye]` |

- **Giải thích ý nghĩa các nhóm mã phản hồi SMTP (RFC 5321):**
  - **`2xx` (*Positive Completion reply*):** Hành động được yêu cầu đã thực hiện thành công hoàn toàn; client có thể tiếp tục bước kế tiếp trong giao dịch (VD: `220` Service ready, `250` Requested mail action okay/completed, `221` Closing channel).
  - **`3xx` (*Positive Intermediate reply*):** Lệnh được chấp nhận nhưng đang chờ thêm dữ liệu/thông tin từ client để hoàn tất (VD: `354 Start mail input; end with <CRLF>.<CRLF>`).
  - **`4xx` (*Transient Negative Completion reply*):** Lỗi tạm thời (VD: mailbox bận, lỗi cục bộ tạm thời); lệnh không thành công lúc này nhưng client nên giữ nguyên thông điệp và **thử gửi lại sau**.
  - **`5xx` (*Permanent Negative Completion reply*):** Lỗi vĩnh viễn (VD: sai cú pháp lệnh `500`, không tồn tại người nhận `550`, từ chối relay `554`); việc gửi lại y nguyên sẽ tiếp tục thất bại.

---

### 3.2. Câu 8.2 — So sánh *Envelope* (`MAIL FROM` / `RCPT TO`) vs. *Message Header* (`From:` / `To:`)

- **Tóm tắt câu hỏi:** So sánh các địa chỉ trong `MAIL FROM` / `RCPT TO` (*the envelope*) với các dòng header `From:` và `To:` gửi sau lệnh `DATA` (*the message header*). Phần nào được server dùng để định tuyến giao thư, và phần nào được người nhận đọc trên trình duyệt/ứng dụng mail?
- **Ảnh minh chứng:**
  `![Exp 8.2 - Envelope vs Message Header (Follow TCP Stream)](../screenshots/part2/exp8_2_envelope_vs_header.png)`
  > **`[Khoanh đỏ trên ảnh: Cửa sổ Follow → TCP Stream (hoặc Packet Details) khoanh rõ hai cặp địa chỉ ở MAIL FROM / RCPT TO và ở From: / To: trong phần dữ liệu sau DATA]`**
- **Bảng so sánh *Envelope* vs. *Message Header* (Exp. 8):**

| Vai trò địa chỉ | Trong **SMTP Envelope** (Lệnh giao thức trước `DATA`) | Trong **Message Header** (Dữ liệu thư sau `DATA`) | Khác biệt quan sát được & Vai trò kỹ thuật |
| :--- | :--- | :--- | :--- |
| **Người gửi (Sender)** | `MAIL FROM: <[...]>` *(Packet `No. [...]`)* | `From: [...]` *(Packet `No. [...]`)* | `[Giống / Khác nhau thế nào? Ghi rõ địa chỉ & tên hiển thị nếu khác]` |
| **Người nhận (Recipient)** | `RCPT TO: <[...]>` *(Packet `No. [...]`)* | `To: [...]` *(Packet `No. [...]`)* | `[Giống / Khác nhau thế nào? Ghi rõ địa chỉ & tên hiển thị nếu khác]` |

- **Khung trả lời:**
  - **Phần Server dùng để định tuyến và giao thư:** SMTP server chỉ căn cứ vào phần **Envelope (`MAIL FROM` và `RCPT TO`)** để xác định hộp thư đích cần chuyển phát và địa chỉ nhận báo lỗi (*bounce address*), tương tự như địa chỉ ghi ngoài phong bì thư tay.
  - **Phần Người nhận đọc:** Trình đọc thư điện tử (*Mail User Agent / MUA*) của người nhận hiển thị phần **Message Header (`From:`, `To:`, `Subject:`, `Date:`)** bên trong nội dung `DATA`, tương tự phần đầu đề bên trong lá thư. *(Vì hai phần tách rời nhau, nếu không có cơ chế xác thực như SPF/DKIM/DMARC, kẻ gửi hoàn toàn có thể giả mạo dòng `From:` khác với `MAIL FROM` — nguyên lý của email spoofing).*

---

### 3.3. Câu 8.3 — Phân mảnh `DATA`, Dấu kết thúc thư & Gói `IMF` tái lắp ráp

- **Tóm tắt câu hỏi:** Sau lệnh `DATA`, nội dung thư được gửi qua nhiều TCP segment. Server biết bức thư kết thúc ở đâu bằng cách nào? Gói nào mang dấu kết thúc đó, và ở gói nào Wireshark hiển thị bức thư đã được tái lắp ráp hoàn chỉnh (**`IMF`**)?
- **Packet `No.` tham chiếu:** Gói mang dấu kết thúc `.`: `No. [...]` · Gói `IMF`: `No. [...]` *(kiểm tra bằng filter `imf`)*
- **Ảnh minh chứng:**
  `![Exp 8.3 - End-of-Data Marker & Reassembled IMF Packet](../screenshots/part2/exp8_3_end_marker_imf.png)`
  > **`[Khoanh đỏ trên ảnh: Chuỗi hex 0d 0a 2e 0d 0a (<CRLF>.<CRLF>) ở Packet Bytes pane và dòng Internet Message Format (IMF) ở gói được Wireshark tái lắp ráp]`**
- **Khung trả lời:**
  - **Cách server nhận biết kết thúc bức thư:** Trong phản hồi `354`, server quy định rõ điểm kết thúc nội dung thư bằng chuỗi ký tự đặc biệt gồm **một dòng chỉ chứa duy nhất dấu chấm đơn độc**: **`<CRLF>.<CRLF>`** (mã hex `0d 0a 2e 0d 0a`, tức `\r\n.\r\n`). *(Nếu nội dung thư thật có dòng bắt đầu bằng dấu chấm, client phải áp dụng kỹ thuật "dot-stuffing" chèn thêm một dấu chấm nữa thành `..`, và server sẽ gỡ bớt trước khi lưu).*
  - **Vị trí trong capture:**
    - Dấu kết thúc `<CRLF>.<CRLF>` nằm trong **gói `No. [...]`**.
    - Wireshark tái lắp ráp toàn bộ các TCP segment của bức thư và giải mã thành tầng **`IMF`** (*Internet Message Format*) tại **gói `No. [...]`**.

---

### 3.4. Câu 8.4 — Thảo luận bảo mật: Nghe lén Plaintext SMTP, `STARTTLS` & Authenticated Mail Submission

- **Tóm tắt câu hỏi:** Kẻ nghe lén trên đường truyền đọc được gì từ capture này? **`STARTTLS`** và **authenticated mail submission** thay đổi điều này như thế nào, và chúng sử dụng những cổng nào?
- **Khung trả lời:**
  - **Những gì kẻ nghe lén (*eavesdropper*) đọc được từ capture:** Vì toàn bộ phiên SMTP chạy ở dạng **văn bản thuần (*plaintext*)**, bất kỳ ai bắt được lưu lượng đều đọc nguyên văn: địa chỉ email người gửi & người nhận (`MAIL FROM`, `RCPT TO`, `From:`, `To:`), tên máy chủ/client (`HELO`), thời gian gửi, tiêu đề (`Subject:`), toàn bộ nội dung bức thư và tệp đính kèm (nếu có) — dễ dàng dùng `Follow → TCP Stream` để tái hiện lại nguyên vẹn bức thư.
  - **Cách `STARTTLS` và Authenticated Mail Submission khắc phục:**
    1. **`STARTTLS` (Opportunistic TLS upgrade — RFC 3207):** Sau phần chào hỏi ban đầu (`EHLO`), client và server thương lượng nâng cấp kết nối TCP hiện tại lên kênh mã hóa **TLS** bằng lệnh `STARTTLS` (thường dùng cho liên lạc server-to-server trên cổng **`25`**, hoặc client submission trên cổng **`587`**). Từ thời điểm bắt tay TLS thành công trở đi, toàn bộ lệnh `MAIL FROM`, `RCPT TO`, xác thực và nội dung `DATA` đều được mã hóa chống nghe lén và chỉnh sửa.
    2. **Authenticated Mail Submission (`AUTH` + TLS — RFC 6409 / RFC 8314):** Dùng cho người dùng đầu cuối (*MUA*) gửi thư qua máy chủ mail của mình: bắt buộc người dùng đăng nhập (`AUTH PLAIN`/`LOGIN`) trên đường truyền đã mã hóa để chống gửi thư giả mạo/spam. Chuẩn hiện đại sử dụng:
       - Cổng **`587`** (*Message Submission*): kết hợp **`STARTTLS`** bắt buộc trước khi gửi thông tin xác thực và nội dung thư.
       - Cổng **`465`** (*Implicit TLS / SMTPS*): thiết lập lớp mã hóa **TLS ngay từ khi kết nối** (trước cả banner `220`), bảo vệ toàn bộ phiên giao dịch ngay từ byte ứng dụng đầu tiên.

---

## 4. Experiment 9 — Retransmission, Duplicate ACK & Teardown *(6 điểm)*

*Display Filter gợi ý:* `tcp.analysis.flags`, `tcp.flags.fin == 1`

### 4.1. Câu 9.1 — Phân tích nhãn Wireshark ở Gói `15` và Gói `17`

- **Tóm tắt câu hỏi:** Wireshark gắn cờ cho **gói `15`** và **gói `17`**. Wireshark gắn chính xác nhãn (*label*) gì cho mỗi gói, và chúng trùng lặp với những gói gốc nào? So sánh `Sequence number`, `Acknowledgment number` và `Payload length` của các gói liên quan.
- **Packet `No.` tham chiếu:** Các gói **`14`, `15`, `16`, `17`** *(kiểm tra thêm gói gốc của Dup ACK trong `smtp-2026.pcapng`)*
- **Ảnh minh chứng:**
  `![Exp 9.1 - TCP Retransmission & Duplicate ACK Labels](../screenshots/part2/exp9_1_retrans_dupack.png)`
  > **`[Khoanh đỏ trên ảnh: Nhãn [TCP Retransmission] ở gói 15 và [TCP Dup ACK ...] ở gói 17 cùng các cột/trường Seq, Ack, Len của các gói 14, 15, 16, 17]`**
- **Bảng đối chiếu gói `14, 15, 16, 17` (Exp. 9 — Bảng bắt buộc):**

| Packet `No.` | Hướng truyền | Nhãn phân tích Wireshark (`Info` / Expert Label) | Trùng lặp với gói nào? | `Seq` (relative) | `Ack` (relative) | `Len` (`TCP Segment Len`) | `TSval` | `TSecr` |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`14`** | `[...]` | `[Gói dữ liệu gốc]` | — | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` |
| **`15`** | `[...]` | `[TCP Retransmission ...]` | Gói **`[14]`** | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` |
| **`16`** | `[...]` | `[Gói ACK bình thường cho ...]` | — | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` |
| **`17`** | `[...]` | `[TCP Dup ACK <gói>#<lần>]` | Gói **`[16]`** | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` |

- **Khung trả lời:**
  - **Gói `15`:** Được Wireshark gắn nhãn chính xác là **`[...]`** *(VD: `[TCP Retransmission]`)*, là bản phát lại của **gói `14`** — hai gói `14` và `15` có cùng `Seq = [...]`, cùng `Ack = [...]` và cùng `Payload length = [...] bytes`.
  - **Gói `17`:** Được Wireshark gắn nhãn chính xác là **`[...]`** *(VD: `[TCP Dup ACK 16#1]`)*, lặp lại giá trị xác nhận của **gói `16`** — hai gói `16` và `17` có cùng `Seq = [...]`, cùng `Ack = [...]` và cùng `Len = 0` bytes.

---

### 4.2. Câu 9.2 — Gói `14` có thực sự bị mất không? Giải thích dựa trên `ACK` và `TSecr`

- **Tóm tắt câu hỏi:** Segment gốc (**gói `14`**) có thực sự bị mất trên mạng không? Hãy sử dụng các giá trị `ACK` trong **gói `16`** và **gói `17`** cùng giá trị **`TSecr`** (*Timestamp Echo Reply*) của chúng để giải thích tại sao gói `17` tồn tại.
- **Packet `No.` tham chiếu:** Gói `14, 15, 16, 17`
- **Ảnh minh chứng:**
  `![Exp 9.2 - TCP Timestamps TSval & TSecr on Packets 14-17](../screenshots/part2/exp9_2_timestamps_tsecr.png)`
  > **`[Khoanh đỏ trên ảnh: Nhánh TCP Options -> Timestamps (TSval và TSecr) mở rộng ở các gói 14, 15, 16, 17 cho thấy TSecr của gói 16 và 17 phản chiếu TSval nào]`**
- **Khung trả lời:**
  - **Gói `14` có thực sự bị mất không?** **Không**, gói `14` đã đến nơi nguyên vẹn.
  - **Bằng chứng từ `ACK` & `TSecr`:**
    1. **Bằng chứng từ `ACK` ở gói `16`:** Gói `16` (gửi từ bên nhận về bên gửi) mang giá trị `Ack = [...]` (`= Seq(14) + Len(14)`), chứng tỏ **bên nhận đã nhận thành công trọn vẹn gói `14`** trước khi nhận bản phát lại `15`.
    2. **Đối chiếu `TSval` và `TSecr`:**
       - Gói `14` (bản gốc) mang `TSval = [...]`; gói `15` (bản phát lại sau khi bên gửi hết thời gian chờ *RTO* hoặc không kịp nhận ACK) mang `TSval = [...]`.
       - Gói `16` mang `TSecr = [...]` (phản chiếu đúng `TSval` của **gói `14`**), chứng minh gói `16` được sinh ra để xác nhận cho **gói gốc `14`**, nhưng có thể đến muộn hoặc chồng chéo thời điểm khiến bên gửi đã kịp phát lại gói `15`.
       - Khi bản phát lại `15` (mang dữ liệu có số `Seq` cũ mà bên nhận đã có sẵn trong buffer) tới nơi, theo quy tắc TCP (RFC 5681), bên nhận lập tức gửi lại một `ACK` chỉ thị con trỏ dữ liệu tiếp theo đang mong đợi — chính là **gói `17`**, với giá trị `Ack = [...]` y hệt gói `16`, nhưng mang **`TSecr = [...]`** phản chiếu `TSval` của **gói `15`** *(hoặc kiểm tra giá trị `TSecr` thực tế trên gói `17` trong Wireshark để khẳng định chính xác)*. Chính vì gói `17` có cùng `Ack` và `Seq` với gói `16` (`Len = 0`) nên Wireshark gắn nhãn `TCP Dup ACK`.

---

### 4.3. Câu 9.3 — Quá trình đóng kết nối (`FIN` / `ACK`)

- **Tóm tắt câu hỏi:** Bên nào gửi gói **`FIN`** đầu tiên, và ngay sau mã phản hồi SMTP nào? Liệt kê các số packet `No.` của các gói `FIN` và `ACK` đóng kết nối TCP.
- **Display Filter:** `tcp.flags.fin == 1` (và quan sát các gói cuối trong capture)
- **Packet `No.` tham chiếu:** Các gói cuối từ `No. [...]` đến `No. [...]`
- **Ảnh minh chứng:**
  `![Exp 9.3 - SMTP TCP Connection Teardown (FIN/ACK)](../screenshots/part2/exp9_3_teardown_fin.png)`
  > **`[Khoanh đỏ trên ảnh: Gói phản hồi SMTP cuối cùng (221) và chuỗi các gói FIN, ACK / ACK đóng kết nối kèm cột No. và hướng Src -> Dst]`**
- **Bảng đóng kết nối `FIN / ACK` (Exp. 9):**

| Bước đóng kết nối | Packet `No.` | Hướng truyền | TCP Flags | `Seq` (relative) | `Ack` (relative) | Ghi chú |
| :--- | :---: | :--- | :---: | :---: | :---: | :--- |
| *(Ngữ cảnh trước khi đóng)* | `[...]` | Server → Client | `[PSH, ACK]` | `[...]` | `[...]` | Phản hồi SMTP **`221`** *(Closing transmission channel)* |
| **1. `FIN` đầu tiên** | `[...]` | `[Server / Client → ...]` | `[FIN, ACK]` | `[...]` | `[...]` | Bên chủ động đóng kết nối trước |
| **2. Phản hồi `FIN` / `ACK`** | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` | `[...]` |
| **3. `ACK` cuối *(nếu có 4 bước)*** | `[...]` | `[...]` | `[ACK]` | `[...]` | `[...]` | Hoàn tất đóng kết nối TCP |

- **Khung trả lời:**
  - **Bên gửi `FIN` đầu tiên:** Căn cứ vào gói `No. [...]`, phía **`[Server / Client]`** là bên gửi gói **`FIN`** đầu tiên, xảy ra ngay sau mã phản hồi SMTP **`[221]`** (khi client gửi lệnh `QUIT` và server xác nhận đóng kênh truyền).
  - **Các gói đóng kết nối:** Chuỗi đóng kết nối TCP gồm các gói `No. [...]` *(liệt kê đầy đủ số `No.` tương ứng với `FIN`/`ACK` trong bảng trên)*.
