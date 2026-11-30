# 📋 KẾ HOẠCH TRIỂN KHAI & CHECKLIST CHI TIẾT — TEAM 3P WIRESHARK

- **Đề bài chuẩn:** `Project2_Wireshark_HK1_2627.docx` (Đồ Án 2 — Mạng Máy Tính HK1 2026–2027)
- **Tổng điểm:** `100 điểm` (**Part 1:** `36đ` · **Part 2:** `27đ` · **Part 3:** `27đ` · **Report Quality & Submission Format:** `10đ`)
- **Mốc dự kiến:** `01/12/2026 – 18/12/2026` *(Lưu ý: Các mốc ngày có thể dịch chuyển linh hoạt theo hạn nộp chính thức trên Moodle)*
- **Tài liệu & Công cụ đi kèm:**
  - 📊 **Bảng tiến độ Excel 5 Sheet:** [KeHoach_DoAn_Wireshark.xlsx](KeHoach_DoAn_Wireshark.xlsx)
  - 📝 **Khung nháp trả lời độc lập (tránh Git conflict):** [part1_draft.md](report/part1_draft.md) · [part2_draft.md](report/part2_draft.md) · [part3_draft.md](report/part3_draft.md)
  - 🤖 **Script kiểm định tự động (`tshark` + ZIP):** [check_submission.py](../scripts/check_submission.py)

---

## 🔄 Luồng Phối Hợp 3 Nhánh Git & Chuẩn Bị Gói Nộp

```text
┌─────────────────────────────┐  ┌─────────────────────────────┐  ┌─────────────────────────────┐
│    Nhánh: part1-dns         │  │    Nhánh: part2-smtp        │  │    Nhánh: part3-traceroute  │
│  [TV1 — DNS UDP vs. TCP]    │  │  [TV2 — SMTP + Biên tập]    │  │  [TV3 — Traceroute + QA]    │
│                             │  │                             │  │                             │
│ • Package/dns_udp_tcp.pcapng│  │ • Phân tích smtp-2026.pcapng│  │ • Package/traceroute.pcapng │
│ • docs/console_logs/part1   │  │ • docs/screenshots/part2/   │  │ • docs/console_logs/part3   │
│ • docs/screenshots/part1/   │  │ • Exp. 6–9 + Dàn trang PDF  │  │ • docs/screenshots/part3/   │
│ • Exp. 1–5                  │  │   trong docs/report/        │  │ • Exp. 10–13 + QA & ZIP     │
└──────────────┬──────────────┘  └──────────────┬──────────────┘  └──────────────┬──────────────┘
               │                                │                                │
               └────────────────────────────────┼────────────────────────────────┘
                                                ▼
                                     ┌─────────────────────┐
                                     │   Nhánh: main       │
                                     │ (Đã QA khớp No.100%)│
                                     └──────────┬──────────┘
                                                ▼
                        ┌───────────────────────────────────────────────┐
                        │  StudentID1_StudentID2_StudentID3.zip         │
                        │  └── StudentID1_StudentID2_StudentID3/        │
                        │      ├── Package/                             │
                        │      │   ├── dns_udp_tcp.pcapng               │
                        │      │   └── traceroute.pcapng                │
                        │      └── StudentID1_StudentID2_StudentID3.pdf │
                        └───────────────────────────────────────────────┘
```

> **🚨 6 LƯU Ý SỐNG CÒN PHẢI ĐỌC TRƯỚC KHI BẮT TAY VÀO LÀM:**
> 1. **Ảnh chụp không khoanh vùng = `0 điểm` bằng chứng:** Mọi ảnh chụp đưa vào báo cáo **bắt buộc** phải vẽ khung đỏ / mũi tên / highlight trực tiếp vào trường dữ liệu trả lời câu hỏi, kèm đoạn console log và số `No.` tương ứng.
> 2. **Cấm dùng `nslookup` / `tracert` mặc định của Windows cho các bước bắt buộc Linux/WSL:** Part 1 (`nslookup` Windows không tự retry TCP ổn định khi `TC=1`) và Part 3 Step 1 (`tracert` không hỗ trợ cờ UDP `-p 53`) bắt buộc chạy trên **WSL (Ubuntu) / Linux / macOS** *(lưu ý trên WSL 2, hop 1 là virtual gateway của máy host Windows)*.
> 3. **Khóa cứng file `.pcapng` trước khi ghi số `No.` (Cấm *Export Specified Packets*):** Không bao giờ dùng *File → Export Specified Packets* để cắt bớt gói tin sau khi đã chụp ảnh và ghi chú số `No.`, vì Wireshark sẽ đánh số lại toàn bộ cột `No.` từ `1` làm lệch toàn bộ trích dẫn.
> 4. **Bật `Relative sequence numbers` trước khi phân tích Part 2:** Vào `Edit → Preferences → Protocols → TCP` bật cả **`Analyze TCP sequence numbers`** và **`Relative sequence numbers`** trước khi đọc `smtp-2026.pcapng` (bắt buộc để khớp các mốc `Ack = 50`, `Seq = 1` ở Exp. 7).
> 5. **Gõ lại `set type=a` trước Step 5 (Part 1) & thêm `-n` / `-d` (Part 3):** Quên `set type=a` sau Step 4 sẽ khiến Step 5 gửi nhầm truy vấn `NS`; quên cờ `-n` (Linux/WSL/macOS) hoặc `-d` (Windows) khi chạy traceroute sẽ sinh hàng chục gói `PTR` phân giải ngược làm rác file capture.
> 6. **Thư mục `Package/` sạch tuyệt đối khi nén `.zip`:** Chỉ chứa **ĐÚNG 2 file** `dns_udp_tcp.pcapng` và `traceroute.pcapng`. Tuyệt đối **KHÔNG** bỏ `smtp-2026.pcapng`, `.gitkeep`, ảnh `.png`, log `.txt` hay file nháp vào `Package/`.

---

## 1. Phân Công Cân Bằng 3 Thành Viên & Lộ Trình 4 Giai Đoạn

### 1.1. Bảng phân công tổng quát (Cân bằng tải & Điểm Barem)

| Thành viên & Nhánh | Phạm vi chuyên môn | Nhiệm vụ bổ sung để cân bằng khối lượng | Đầu ra thư mục | Tỷ trọng điểm |
| :--- | :--- | :--- | :--- | :---: |
| **Thành viên 1**<br>(`part1-dns`) | **Part 1: DNS over UDP vs. TCP**<br>*(Experiments 1, 2, 3, 4, 5)* | Cài đặt & chạy kịch bản WSL/Linux 5 bước (`set vc`, root referral `TC=1`, `set debug`), lập bảng Exp. 3. | `Package/dns_udp_tcp.pcapng`<br>`docs/console_logs/`<br>`docs/screenshots/part1/` | **36 điểm** |
| **Thành viên 2**<br>(`part2-smtp`) | **Part 2: Phân tích SMTP**<br>*(Experiments 6, 7, 8, 9)* | **Chủ trì Biên tập & Dàn trang Báo cáo PDF tổng hợp** (vì Part 2 dùng sẵn `smtp-2026.pcapng`, không mất công bắt gói mới). | `docs/screenshots/part2/`<br>`docs/report/` | **27 điểm** + Đồng chủ trì **10 điểm Report Quality** |
| **Thành viên 3**<br>(`part3-traceroute`) | **Part 3: Traceroute UDP vs. ICMP**<br>*(Experiments 10, 11, 12, 13)* | **Chủ trì Kiểm định chéo (QA) & Đóng gói Nộp bài** (rà soát 100% số `No.` khớp `.pcapng`, 100% ảnh đã highlight, tạo file `.zip` chuẩn). | `Package/traceroute.pcapng`<br>`docs/console_logs/`<br>`docs/screenshots/part3/` | **27 điểm** + Đồng chủ trì **10 điểm Report Quality** |

### 1.2. Timeline 4 Giai đoạn (`01/12/2026 – 18/12/2026`)
*(Ghi chú: Có thể dịch chuyển linh hoạt theo hạn nộp chính thức trên Moodle)*

| Giai đoạn | Thời gian dự kiến | Công việc trọng tâm của 3 thành viên | Mốc nghiệm thu (Checkpoint) | Trạng thái |
| :--- | :---: | :--- | :--- | :---: |
| **Giai đoạn 1: Môi trường & Chốt Capture** | `01/12 – 04/12` | • **TV1:** Chuẩn bị WSL/Linux, flush DNS cache, chạy trọn vẹn Steps 1–5 `nslookup` -> xuất `Package/dns_udp_tcp.pcapng` + log `console_logs/`.<br>• **TV3:** Chạy Step 1 (`traceroute -n -p 53 8.8.8.8`) & Step 2 (`sudo traceroute -n -I 8.8.8.8` / `tracert -d 8.8.8.8`) -> xuất `Package/traceroute.pcapng` + log `console_logs/`.<br>• **TV2:** Bật `Relative sequence numbers` trên Wireshark, bóc tách khung 45 gói của `smtp-2026.pcapng` và dựng template báo cáo chung trong `docs/report/`. | **Checkpoint 1:** Khóa cứng 2 file `.pcapng` trong `Package/`. Tuyệt đối không bắt lại từ bước này trở đi để cố định số `No.`. | `[ ]` |
| **Giai đoạn 2: Phân tích 13 Experiments & Chụp ảnh** | `05/12 – 11/12` | • **TV1:** Trả lời đủ ý Exp. 1–5, lập bảng Exp. 3, chụp & khoanh đỏ ảnh `docs/screenshots/part1/`.<br>• **TV2:** Trả lời đủ ý Exp. 6–9, lập bảng lệnh/mã phản hồi Exp. 8, chụp & khoanh đỏ ảnh `docs/screenshots/part2/`.<br>• **TV3:** Trả lời đủ ý Exp. 10–13, lập bảng Exp. 13, chụp & khoanh đỏ ảnh `docs/screenshots/part3/`. | **Checkpoint 2:** Đủ nháp toàn bộ câu trả lời (không sót ý con nào) + 100% ảnh minh chứng đã được khoanh đỏ / highlight. | `[ ]` |
| **Giai đoạn 3: Ghép Báo cáo, Cross-Review & Xuất PDF** | `12/12 – 15/12` | • Merge nội dung 3 nhánh `part1-dns`, `part2-smtp`, `part3-traceroute` lên `main`.<br>• **TV2** dàn trang đồng bộ font chữ, bảng biểu, caption ảnh, đánh số `Figure/Table` và xuất bản PDF hoàn chỉnh v1.0.<br>• Cả 3 thành viên đọc chéo kiểm chứng câu trả lời & số liệu của nhau. | **Checkpoint 3:** Có bản báo cáo PDF hoàn chỉnh v1.0 đủ 3 Part, đúng chuẩn thuật ngữ. | `[ ]` |
| **Giai đoạn 4: QA Gói nộp cuối cùng & Nộp bài** | `16/12 – 18/12`<br>*(hoặc Trước Deadline)* | • **TV3** mở trực tiếp `Package/dns_udp_tcp.pcapng` & `Package/traceroute.pcapng` (cùng `smtp-2026.pcapng`) đối chiếu lại **từng số Packet `No.`** có trong PDF.<br>• Rà soát toàn bộ ảnh xem có sót ảnh chưa khoanh vùng không.<br>• Nén đúng cấu trúc `StudentID1_StudentID2_StudentID3.zip`, giải nén thử ở thư mục khác để kiểm chứng, rồi nộp Moodle. | **Checkpoint 4:** Chốt gói `.zip` sạch 100% tiêu chí Rubric (100 điểm) và nộp đúng hạn. | `[ ]` |

---

## 2. Thành Viên 1 — Part 1: DNS over UDP vs. DNS over TCP (`part1-dns` · 36 điểm)

### 2.1. Chuẩn bị & Bắt gói `Package/dns_udp_tcp.pcapng` (`6 điểm`)
- [ ] Chuẩn bị môi trường **WSL (Ubuntu) / Linux / macOS** (không dùng `nslookup` mặc định của Windows vì lỗi không tự retry TCP khi `TC=1`).
- [ ] Xóa DNS cache cục bộ (`resolvectl flush-caches` / `ipconfig /flushdns` / `dscacheutil -flushcache`).
- [ ] Mở Wireshark trên đúng card mạng đang hoạt động (**không đặt Capture Filter**). *(Lưu ý WSL 2: kiểm tra giữa card Wi-Fi/Ethernet chính và card ảo `vEthernet (WSL)` xem interface nào thực sự bắt được gói đi ra `8.8.8.8` trước khi bấm Start Capture).*
- [ ] Chạy lần lượt 5 bước `nslookup` tương tác:
  - Step 1: `nslookup` → `server 8.8.8.8`
  - Step 2: `tuoitre.vn` *(UDP thường)*
  - Step 3: `set vc` → `tuoitre.vn` *(forced TCP)* → `set novc`
  - Step 4: `set type=ns` → `.` → `set type=a` → `a.root-servers.net` *(hoặc 1 root server bất kỳ)*
  - Step 5: `server <IP_root_server>` → `tuoitre.vn` *(UDP `TC=1` tự fallback TCP)* → `set debug` → `tuoitre.vn` → `exit`
  - *(⚠️ Cực kỳ dễ sai: bắt buộc gõ `set type=a` trước Step 5, nếu quên `nslookup` sẽ gửi nhầm truy vấn `NS` thay vì `A`; đồng thời kiểm tra log phải hiện dòng `;; Truncated, retrying in TCP mode.` + `*** Can't find tuoitre.vn: No answer`).*
- [ ] Lưu nguyên vẹn toàn bộ log console (bao gồm cả output `set debug`) vào `docs/console_logs/part1_nslookup.txt`.
- [ ] Dừng Wireshark và lưu toàn bộ capture thành `Package/dns_udp_tcp.pcapng` — **khóa file ngay, không sửa/cắt lọc lại**.

### 2.2. Experiment 1 — The DNS Message over UDP (Step 2) (`7 điểm`)
*Filter gợi ý:* `dns && udp && dns.qry.name == "tuoitre.vn"`
- [ ] **Ý 1.1:** Ghi rõ **số packet `No.`** của gói DNS Query và DNS Response (Step 2). Xác định giao thức giao vận (`UDP`), `Source Port` / `Destination Port` của cả 2 gói. Giải thích port nào định danh dịch vụ DNS (`53`), bên nào dùng nó, tại sao client dùng ephemeral port khác, và xác nhận có gói nào thiết lập kết nối trước Query hay không (*không*).
  - 📸 *Khoanh đỏ trên ảnh:* Cột `No.`, dòng `User Datagram Protocol` (`Src Port`, `Dst Port = 53`).
- [ ] **Ý 1.2:** Mở rộng tầng DNS của gói Query, liệt kê đủ 6 trường Header: `Transaction ID`, `Flags`, `Questions`, `Answer RRs`, `Authority RRs`, `Additional RRs`. Giải thích công dụng từng trường và cơ chế client khớp Response với Query (qua `Transaction ID` + 4-tuple socket).
  - 📸 *Khoanh đỏ trên ảnh:* `Transaction ID` (trên cả Query & Response) và 4 bộ đếm `Questions / Answer / Authority / Additional RRs`.
- [ ] **Ý 1.3:** Trong phần `Question`, nêu rõ `Name`, `Type` (`A`), `Class` (`IN`). Trong cửa sổ **Packet Bytes pane** (hex), giải thích cách mã hóa nhãn độ dài (*length-prefixed labels*): `07 74 75 6f 69 74 72 65 02 76 6e 00` (`7tuoitre` + `2vn` + `0x00` kết thúc).
  - 📸 *Khoanh đỏ trên ảnh:* Dòng `Queries` ở Packet Details và chuỗi hex `07 74 75 6f 69 74 72 65 02 76 6e 00` ở Packet Bytes pane.
- [ ] **Ý 1.4:** Trong gói Response, ghi rõ giá trị và ý nghĩa của 7 cờ: `QR`, `Opcode`, `AA`, `TC`, `RD`, `RA`, `RCODE`. Cho biết ai yêu cầu đệ quy (`RD=1` từ client) và server có hỗ trợ không (`RA=1` từ `8.8.8.8`).
  - 📸 *Khoanh đỏ trên ảnh:* Toàn bộ nhánh `Flags` đã mở rộng của gói Response (`QR=1`, `AA=0`, `TC=0`, `RD=1`, `RA=1`, `RCODE=0`).
- [ ] **Ý 1.5:** Liệt kê toàn bộ Answer Resource Records (`Name`, `Type`, `Class`, `TTL`, `Address/Data`). Giải thích ý nghĩa của `TTL` với DNS client/resolver. Ghi rõ `UDP Length` của Query và Response, cùng thời gian phản hồi (`Time` trong DNS layer hoặc chênh lệch timestamp giữa Response và Query).
  - 📸 *Khoanh đỏ trên ảnh:* Mục `Answers` (`TTL`, `Address`), dòng `Length` trong UDP header và trường `[Time: ... seconds]` trong DNS response.

### 2.3. Experiment 2 — Forcing DNS over TCP (Step 3) (`7 điểm`)
*Filter gợi ý:* `tcp.stream eq <N>` (tìm qua `tcp.flags.syn == 1 && tcp.port == 53`)
- [ ] **Ý 2.1:** Ghi rõ **số packet `No.`** của: TCP Handshake (`SYN`, `SYN-ACK`, `ACK`), gói DNS Query, gói DNS Response, và quá trình đóng kết nối (`FIN` / `ACK`). Xác định bên nào đóng kết nối trước (`Client` sau khi nhận câu trả lời từ `nslookup` hay `Server` — đối chiếu trực tiếp gói `FIN` đầu tiên).
  - 📸 *Khoanh đỏ trên ảnh:* Danh sách gói trong `tcp.stream eq <N>` thấy rõ chuỗi `SYN → SYN,ACK → ACK → DNS Query → DNS Response → FIN`.
- [ ] **Ý 2.2:** Trong các TCP segment mang DNS Query và Response, tìm trường **`2-byte Length` prefix** đứng ngay trước DNS Header. Ghi rõ giá trị của nó ở cả 2 gói *(lưu ý: giá trị `Length` này **chỉ tính phần DNS message**, không bao gồm chính 2 byte prefix đó và không tính TCP/IP header)* và giải thích tại sao TCP cần trường `Length` này còn UDP thì không (*TCP là byte stream không có ranh giới message, UDP mỗi datagram là 1 message hoàn chỉnh*).
  - 📸 *Khoanh đỏ trên ảnh:* Trường `Length: <value>` trong DNS over TCP header + 2 byte tương ứng ở Bytes pane.
- [ ] **Ý 2.3:** DNS dùng port nào trên TCP (`53`), có giống UDP không? So sánh bản tin DNS bên trong (Header fields, Flags, Question, Answer RRs) giữa Step 3 và Experiment 1: điểm nào giống, điểm nào khác (chú ý `Transaction ID` mới và phần `Length` prefix)? Rút ra kết luận về sự tách biệt giữa tầng Ứng dụng và tầng Giao vận.

### 2.4. Experiment 3 — UDP vs. TCP Side by Side (Step 2 vs. Step 3) (`6 điểm`)
- [ ] **Ý 3.1:** Lập bảng so sánh đầy đủ giữa Step 2 (UDP) và Step 3 (TCP) với đủ 4 chỉ số:
  - Số lượng gói tin (`Number of packets`)
  - Tổng số byte trên đường truyền (`Total bytes on the wire` — cộng cột `Length` các frame thuộc phiên đó)
  - Tổng số byte Header tầng Giao vận + Mạng (`UDP` `8B` hoặc `TCP` `20B+options` + `IPv4` `20B` trên từng gói)
  - Thời gian từ gói đầu tiên tới khi nhận được câu trả lời (`Time from first packet to answer`, tính từ `SYN` ở Step 3 và từ Query ở Step 2)
- [ ] **Ý 3.2:** Phương thức nào tốn ít chi phí hơn và chênh lệch bao nhiêu (gói, byte, ms)? Giải thích phần gói/byte/thời gian phát sinh của TCP đến từ đâu (`3-way handshake`, `ACK` trung gian, `2-byte length`, `TCP options`, `4-way teardown`).
- [ ] **Ý 3.3:** Người dùng có thấy khác biệt gì trong kết quả đầu ra của `nslookup` giữa Step 2 và Step 3 không? Điều này nói lên vai trò gì của tầng Giao vận (*Transport transparency*)?

### 2.5. Experiment 4 — Truncated UDP Response and Automatic Fallback (Steps 4–5) (`6 điểm`)
*Filter gợi ý:* `dns.flags.truncated == 1`, `dns && ip.addr == <IP_root_server>`
- [ ] **Ý 4.1:** Ở Step 4, xác định `Query Type` (`NS`) và `Query Name` (`<Root>`) dùng để tìm root servers, và cách root name `"."` được mã hóa trong gói tin (`0x00` — 1 byte null label). Nêu tên root server đã chọn (ví dụ `a.root-servers.net`) và địa chỉ IP trả về cho nó.
  - 📸 *Khoanh đỏ trên ảnh:* `Name: <Root>` và byte `00` ở Bytes pane, kèm gói `A` query/response của root server đã chọn.
- [ ] **Ý 4.2:** Ở Step 5, tìm đúng chuỗi 5 sự kiện: `UDP Query → UDP Response (TC=1) → TCP Handshake (SYN/SYN-ACK/ACK) → TCP Query → TCP Response`. Ghi đủ **số packet `No.`** và **timestamp** của từng gói.
  - 📸 *Khoanh đỏ trên ảnh:* Bảng danh sách packet lọc theo IP root server hiển thị đầy đủ chuỗi UDP + TCP fallback cùng cột `No.` và `Time`.
- [ ] **Ý 4.3:** Trong gói **UDP Response** từ root server, nêu giá trị của `TC` (`1`), `AA` (`0`), `RA` (`0`). So sánh `UDP Length` và số lượng bản ghi (`Answer / Authority / Additional RRs`) của UDP Response với TCP Response ngay sau đó.
  - 📸 *Khoanh đỏ trên ảnh:* Bit `TC = 1`, `AA = 0`, `RA = 0` trong Flags của UDP Response, và số lượng RRs của bản TCP Response đầy đủ.
- [ ] **Ý 4.4:** Giải thích sự khác biệt giữa **Recursive resolution** (`8.8.8.8` ở Step 2 trả thẳng IP của `tuoitre.vn`, `RD=1, RA=1`) và **Iterative resolution** (Root server ở Step 5 chỉ trả về *referral*, dù `RD=1` hay `0` thì `RA=0` vì root server không thực hiện đệ quy).
- [ ] **Ý 4.5:** So sánh ai là bên quyết định dùng TCP và nguyên nhân kích hoạt giữa Step 3 (*client chủ động ép qua `set vc`*) và Step 5 (*server trả UDP `TC=1` ép client tự fallback sang TCP*). Tính thời gian trễ phát sinh thêm của cơ chế fallback (Step 5) so với ép TCP trực tiếp (Step 3).

### 2.6. Experiment 5 — Why Was the Reply Too Large? (`set debug`) (`4 điểm`)
- [ ] **Ý 5.1:** Giải thích tại sao dù root server đã trả lời thành công (`NOERROR`) nhưng `nslookup` lại in `"*** Can't find tuoitre.vn: No answer"` (*do `Answer RRs = 0`, server không trả IP của `tuoitre.vn` mà chỉ trả referral ở phần Authority/Additional*). Nêu chính xác số lượng `Answer`, `Authority`, `Additional` RRs trong phần `set debug`.
- [ ] **Ý 5.2:** Cho biết phần `Authority` trỏ tới zone nào (`vn.`). Liệt kê các loại Resource Record xuất hiện trong `Authority` (`NS`) và `Additional` (`A`, `AAAA`) kèm ý nghĩa từng loại. Giải thích tại sao các bản ghi `Additional` (**glue records**) lại cần thiết (*tránh vòng lặp phụ thuộc khi tên nameserver của `.vn` lại nằm chính trong miền `.vn`*).
  - 📸 *Khoanh đỏ trên ảnh:* Khối `Authoritative nameservers` (zone `vn`, `Type: NS`) và `Additional records` (`Type: A / AAAA` glue records) trong Wireshark hoặc kết hợp đối chiếu `set debug`.
- [ ] **Ý 5.3:** Dựa trên số lượng và kích thước các bản ghi referral/glue (cộng gộp từ output `set debug` / gói TCP response), giải thích vì sao gói trả lời vượt quá giới hạn **512 bytes** của UDP DNS truyền thống (RFC 1035), trong khi câu trả lời từ `8.8.8.8` ở Step 2 lại gọn nhẹ vừa đủ dưới ngưỡng này.
- [ ] **Ý 5.4:** Thảo luận bảo mật: Wireshark đọc được rõ mọi tên miền ở cả UDP và TCP. Vậy **DNS over TCP có bảo mật/riêng tư hơn DNS over UDP không?** (*Không, cả hai đều plaintext*). Giải thích **DNS over TLS (DoT — port `853`)** và **DNS over HTTPS (DoH — port `443`)** khắc phục vấn đề này như thế nào.

---

## 3. Thành Viên 2 — Part 2: Phân Tích SMTP & Biên Tập Báo Cáo PDF (`part2-smtp` · 27đ + 10đ Report)

### 3.1. Thiết lập Wireshark cho `smtp-2026.pcapng`
- [ ] Mở file `smtp-2026.pcapng` (từ thư mục gốc đề bài, **tuyệt đối không copy vào `Package/`** — đề bài quy định không nộp lại file này).
- [ ] Vào `Edit → Preferences → Protocols → TCP` → bật cả **`Analyze TCP sequence numbers`** và **`Relative sequence numbers`** *(bắt buộc để khớp `Ack = 50`, `Seq = 1` ở Exp. 7)*.

### 3.2. Experiment 6 — Connection & Ports (`6 điểm`)
*Filter gợi ý:* `smtp` hoặc không lọc để thấy 3 gói bắt tay đầu tiên.
- [ ] **Ý 6.1:** Xác định port server SMTP (`25`), port client đang dùng, và giao thức giao vận (`TCP`). Giải thích vì sao SMTP bắt buộc phải chạy trên TCP (*cần truyền tin cậy, đúng thứ tự, không mất ký tự trong chuỗi lệnh/thư điện tử*).
  - 📸 *Khoanh đỏ trên ảnh:* `Src Port` (client) và `Dst Port: 25` (server) ở phần Transmission Control Protocol.
- [ ] **Ý 6.2:** Xác định gói tin yêu cầu kết nối từ client (*"telnet request"* — gói `SYN` đầu tiên). Nêu cờ TCP đánh dấu bắt đầu kết nối (`SYN`). Ghi rõ **số packet `No.`** của cả 3 bước handshake (`SYN`, `SYN-ACK`, `ACK`) và giá trị **`MSS`** mà mỗi bên quảng bá trong TCP Options.
  - 📸 *Khoanh đỏ trên ảnh:* Cờ `Syn: Set` + trường `Maximum segment size` trong TCP Options của cả gói `SYN` và `SYN-ACK`.
- [ ] **Ý 6.3:** Xác định gói tin chứa mã phản hồi **`220`** từ server. Cho biết trong SMTP, bên nào gửi thông điệp tầng ứng dụng đầu tiên: client hay server (*server gửi banner `220` trước*).
  - 📸 *Khoanh đỏ trên ảnh:* Cột `No.` và mã `220` trong nhánh `Simple Mail Transfer Protocol`.

### 3.3. Experiment 7 — Sequence & Acknowledgment Numbers (`6 điểm`)
- [ ] **Ý 7.1:** Xác định gói tin đầu tiên mà client xác nhận (`ACK`) cho phản hồi `220` của server, ghi rõ số **`Acknowledgment number (relative)`**. So sánh số `ACK` này với `TCP payload length` của gói `220`.
  - 📸 *Khoanh đỏ trên ảnh:* `Acknowledgment number` của gói client ACK và `TCP Segment Len` của gói `220`.
- [ ] **Ý 7.2:** Giải thích hiện tượng: số `ACK` lớn hơn độ dài payload của gói `220` đúng **1 byte** — vậy 1 byte trước gói `220` đến từ đâu (*do cờ `SYN` của server ở bước `SYN-ACK` tiêu tốn 1 sequence number ảo*). Tương tự, gói client gửi `ACK` đó mang `Sequence number = 1` — hỏi client đã gửi gì để tiêu tốn seq `0` (*gói `SYN` mở kết nối của client*).
- [ ] **Ý 7.3:** Với lệnh **`HELO`** (client → server) và phản hồi **`250`** (server → client), kiểm chứng trực tiếp bằng số liệu trong Wireshark công thức **`next sequence number = sequence number + payload length`** theo cả hai chiều (ghi rõ `No.`, `Seq`, `Len`, `Next Seq` và `ACK` đáp trả tương ứng).
  - 📸 *Khoanh đỏ trên ảnh:* Giá trị `Sequence Number`, `Next Sequence Number` và `TCP Segment Len` ở gói `HELO` và gói `250`.

### 3.4. Experiment 8 — The SMTP Dialogue (`9 điểm`)
*Filter gợi ý:* `tcp.len > 0`, `smtp.req.command`, `smtp.response.code`, `imf`
- [ ] **Ý 8.1:** Áp dụng bộ lọc `tcp.len > 0` -> ghi rõ **tổng số gói hiển thị**. Từ đó lập **bảng liệt kê theo đúng thứ tự thời gian** mọi lệnh client (`HELO`, `MAIL FROM`, `RCPT TO`, `DATA`, nội dung + `.`, `QUIT`) và mọi mã phản hồi server (`220`, `250`, `354`, `221`...), kèm số `No.`. Giải thích ý nghĩa các nhóm mã phản hồi **`2xx`**, **`3xx`**, **`4xx`/`5xx`**.
  - 📸 *Khoanh đỏ trên ảnh:* Thanh filter `tcp.len > 0` và bảng đếm số gói hiển thị ở thanh trạng thái góc dưới Wireshark (`Displayed: ...`).
- [ ] **Ý 8.2:** So sánh địa chỉ email trong **`MAIL FROM` / `RCPT TO` (Envelope)** với dòng **`From:` / `To:` (Message Header)** bên trong phần dữ liệu gửi sau `DATA` (có thể dùng `Follow → TCP Stream`). Giải thích phần nào được SMTP server dùng để định tuyến/giao thư (*Envelope*) và phần nào được trình đọc mail hiển thị cho người nhận (*Message Header*).
  - 📸 *Khoanh đỏ trên ảnh:* Cửa sổ `Follow TCP Stream` hoặc Packet Details khoanh đỏ rõ sự giống/khác nhau giữa `MAIL FROM/RCPT TO` và `From:/To:`.
- [ ] **Ý 8.3:** Sau lệnh `DATA`, nội dung thư được chia qua nhiều TCP segment. Giải thích cách server biết điểm kết thúc thư (dòng chỉ có dấu chấm đơn độc **`<CRLF>.<CRLF>`**). Ghi rõ **số packet `No.`** mang dấu kết thúc đó và **số packet `No.`** nơi Wireshark hiển thị bức thư đã tái lắp ráp hoàn chỉnh ở tầng **`IMF`** (`Internet Message Format`, dùng filter `imf`).
  - 📸 *Khoanh đỏ trên ảnh:* Dấu kết thúc `.` (`0d 0a 2e 0d 0a`) và gói được giải mã thành `Internet Message Format`.
- [ ] **Ý 8.4:** Thảo luận bảo mật: Kẻ nghe lén trên đường truyền đọc được những gì từ capture này? Giải thích **`STARTTLS`** (nâng cấp mã hóa TLS trên port `25`/`587`) và **Authenticated Mail Submission** (port `587` dùng `STARTTLS` hoặc port `465` dùng implicit TLS + `AUTH`) thay đổi điều này ra sao.

### 3.5. Experiment 9 — Retransmission, Duplicate ACK & Teardown (`6 điểm`)
*Filter gợi ý:* `tcp.analysis.flags`, `tcp.flags.fin == 1`
- [ ] **Ý 9.1:** Kiểm tra cờ phân tích của Wireshark ở **gói `15`** và **gói `17`**. Ghi chính xác nhãn (*Expert Info / Info label*) mà Wireshark gắn cho từng gói (`TCP Retransmission` / `TCP Dup ACK ...`), cho biết chúng trùng lặp với gói gốc nào, và lập bảng so sánh `Sequence number`, `Acknowledgment number`, `Payload length` giữa gói gốc và gói được gắn cờ.
  - 📸 *Khoanh đỏ trên ảnh:* Nhãn `[TCP Retransmission]` / `[TCP Dup ACK]` ở gói `15`, `17` và `Seq/Ack/Len` của các gói `14, 15, 16, 17`.
- [ ] **Ý 9.2:** Trả lời: **Gói gốc (gói `14`) có thực sự bị mất trên mạng không?** Dùng giá trị `ACK` trong **gói `16`** và **gói `17`** cùng trường TCP Timestamp **`TSecr`** (Timestamp Echo Reply) đối chiếu trực tiếp với **`TSval`** của **gói `14`** và **gói `15`** *(kiểm tra `TSecr` của gói `16` khớp `TSval` gói `14` chứng tỏ gói `14` đã tới server bình thường; còn `TSecr` của gói `17` khớp `TSval` gói `15` chứng tỏ gói `17` là Dup ACK phản hồi bản phát lại `15` — đối chiếu trực tiếp trên file `smtp-2026.pcapng` để ghi số liệu chính xác)*.
  - 📸 *Khoanh đỏ trên ảnh:* Trường `Timestamps` (`TSval` và `TSecr`) mở rộng ở các gói `14`, `15`, `16`, `17`.
- [ ] **Ý 9.3:** Cho biết bên nào gửi gói **`FIN`** đầu tiên, ngay sau mã phản hồi SMTP nào (`221`?), và liệt kê đầy đủ **số packet `No.`** của các gói `FIN` và `ACK` đóng kết nối TCP.
  - 📸 *Khoanh đỏ trên ảnh:* Các gói `FIN, ACK` / `ACK` cuối phiên trong capture.

### 3.6. Nhiệm vụ Biên tập & Dàn trang Báo cáo PDF (`docs/report/` — đồng chủ trì `10 điểm Report Quality`)
- [ ] Thiết kế template báo cáo chuẩn kỹ thuật (Word/LaTeX/Markdown -> xuất PDF), thống nhất mục lục, font, màu sắc, header/footer (tên nhóm, MSSV 3 thành viên).
- [ ] Ghép nội dung Exp. 1–5 (từ TV1), Exp. 6–9 (từ TV2), Exp. 10–13 (từ TV3) vào báo cáo hoàn chỉnh.
- [ ] Đảm bảo mọi ảnh chụp đều có caption đánh số (`Figure 1.1...`), đặt sát đoạn log console tương ứng và có ghi chú số `No.`.
- [ ] Xuất file PDF đặt đúng tên chuẩn `StudentID1_StudentID2_StudentID3.pdf` trong `docs/report/` để chuyển sang TV3 kiểm định chéo.

---

## 4. Thành Viên 3 — Part 3: Traceroute UDP vs. ICMP & QA/Đóng Gói (`part3-traceroute` · 27đ + 10đ QA)

### 4.1. Chuẩn bị & Bắt gói `Package/traceroute.pcapng` (`5 điểm`)
- [ ] Chuẩn bị môi trường chạy cả 2 phương pháp (WSL Ubuntu / Linux / macOS cho Step 1; Linux/macOS hoặc Windows `tracert` cho Step 2). Ghi chép chính xác **tên OS** và **câu lệnh đầy đủ** cho từng step. *(Lưu ý trên WSL 2: hop 1 của traceroute thường là virtual gateway của máy host Windows, và trong Wireshark cần chọn đúng interface bắt được lưu lượng ra `8.8.8.8`).*
- [ ] Mở Wireshark trên card mạng đang hoạt động (**không đặt Capture Filter**).
- [ ] Chạy **Step 1 (UDP Probes):** `traceroute -n -p 53 8.8.8.8` *(bắt buộc thêm `-n` trên Linux/WSL/macOS để tắt phân giải ngược `PTR`, tránh sinh hàng chục gói DNS làm nhiễu capture)* → đợi lệnh kết thúc hoàn toàn.
- [ ] Chạy **Step 2 (ICMP Echo Probes):** `sudo traceroute -n -I 8.8.8.8` (hoặc `traceroute -n -I 8.8.8.8` trên macOS / `tracert -d 8.8.8.8` trên Windows — dùng `-d` để tắt `PTR` lookup) → đợi lệnh kết thúc hoàn toàn.
- [ ] Lưu nguyên vẹn output console của cả 2 lệnh (kèm dòng ghi OS & command) vào `docs/console_logs/part3_traceroute.txt`.
- [ ] Dừng Wireshark và lưu toàn bộ capture thành `Package/traceroute.pcapng` — **khóa file ngay, không sửa/cắt lọc lại**.

### 4.2. Experiment 10 — UDP Probes (Step 1) (`6 điểm`)
*Filter gợi ý:* `ip.dst == 8.8.8.8 && udp`, `dns`
- [ ] **Ý 10.1:** Xác định giao thức giao vận của các probe (`UDP`). Lập bảng cho **6 probe đầu tiên** gồm: `No.`, `TTL`, `Source Port`, `Destination Port`, `UDP Payload Length`. Nhận xét quy luật của `Source Port` và `Destination Port` (tăng dần hay cố định?). Đọc mục `-p` trong `man traceroute` trên đúng OS đã chạy và kiểm chứng xem hành vi thực tế có khớp mô tả của `man traceroute` không (*trên Linux `traceroute` mặc định tăng `DstPort` từ giá trị `-p`, còn một số bản/cờ hoặc macOS giữ/tăng khác — đối chiếu trực tiếp kết quả thực tế!*).
  - 📸 *Khoanh đỏ trên ảnh:* Bảng 6 gói UDP probe đầu kèm cột `TTL` (hoặc chi tiết IPv4 TTL) và `Src/Dst Port`, `Length`.
- [ ] **Ý 10.2:** Nêu địa chỉ IP nguồn của máy host (`Source IP`). Đếm có **bao nhiêu probe được gửi cho mỗi giá trị TTL** (thường là `3`), **tổng cộng bao nhiêu probe đã được gửi đi trước khi gói reply đầu tiên quay về**, và giá trị **TTL của probe cuối cùng** gửi đi trước khi reply đầu tiên đến *(lưu ý traceroute gửi song song nhiều probe theo cửa sổ `Nqueries`)*.
  - 📸 *Khoanh đỏ trên ảnh:* Khoảng gói từ probe đầu tiên đến gói ICMP reply đầu tiên (cho thấy số probe đã bắn trước khi nhận reply).
- [ ] **Ý 10.3:** Áp dụng bộ lọc `dns`. Kiểm tra xem Wireshark có giải mã nhầm probe nào thành **`DNS`** không (*các gói có `SrcPort = 53` hoặc `DstPort = 53`*), liệt kê các gói đó và giải thích nguyên nhân (*Wireshark giải mã theo well-known port 53*), đồng thời khẳng định chúng **có phải bản tin DNS thật không** (*Không — chỉ là payload rác/padding của traceroute nên thường báo `[Malformed Packet: DNS]`*).
  - 📸 *Khoanh đỏ trên ảnh:* Gói probe mang port `53` bị Wireshark gắn protocol `DNS` / `Malformed Packet`.

### 4.3. Experiment 11 — ICMP Time Exceeded Replies (`6 điểm`)
*Filter gợi ý:* `icmp.type == 11`, `icmp.type == 3`, `ip.ttl == <x>`
- [ ] **Ý 11.1:** Với các gói trả lời từ **hop 1** và **hop 3**, ghi rõ `Source IP`, `ICMP Type` (`11`) và `ICMP Code` (`0` — *Time to live exceeded in transit*). Cho biết **phần nào của gói probe gốc được copy nhét vào bên trong payload của bản tin ICMP** (*IP header gốc 20B + ít nhất 8 byte đầu của tầng giao vận gốc: 8 byte UDP header gồm Src/Dst Port, Length, Checksum*).
  - 📸 *Khoanh đỏ trên ảnh:* `Source IP`, `Type: 11`, `Code: 0`, và phần `Internet Protocol` + `User Datagram Protocol` lồng bên trong gói ICMP của hop 1 & hop 3.
- [ ] **Ý 11.2:** Dùng thông tin copy đó (cặp `Src/Dst Port` đối với UDP, hoặc `Identifier + Sequence number` đối với ICMP) để **ghép chính xác 1 gói reply với đúng gói probe gốc đã gây ra nó**. Tính `RTT` bằng hiệu timestamp (`Timestamp_reply - Timestamp_probe`) và so sánh với thời gian `ms` in trên màn hình `traceroute`.
  - 📸 *Khoanh đỏ trên ảnh:* Cặp port (hoặc ID/Seq) khớp nhau giữa gói probe gốc và gói ICMP copy, kèm cột `Time` của cả 2 gói.
- [ ] **Ý 11.3:** Chọn 1 hop bị in **`* * *`**. Dùng filter `ip.ttl == <x>` liệt kê đủ các probe đã gửi cho hop đó, sau đó dùng `icmp.type == 3` và `icmp.type == 11` tìm xem có bất kỳ gói ICMP nào tham chiếu tới các port/sequence của các probe đó không.
  - **BẮT BUỘC PHẢI CÓ ẢNH CHỤP BẰNG CHỨNG CHO HOP `* * *`:** Chụp màn hình gói `ICMP Destination Unreachable` tìm thấy (khoanh đỏ `Type`, `Code`, `Source IP` và `copied probe ports`); **hoặc ngay cả khi không có gói nào phản hồi (`0 gói khớp`)**, vẫn **bắt buộc chụp màn hình** thanh filter `icmp.type == 3` (hoặc filter theo port của các probe hop `* * *`) cho thấy danh sách trống **`0 gói khớp`** làm bằng chứng! Giải thích vì sao ra `* * *` (bị router drop im lặng, firewall chặn, hoặc reply về muộn hơn timeout của traceroute — nếu có reply về muộn, so sánh timestamp với timeout mặc định 5s của traceroute).
- [ ] **Ý 11.4:** Kiểm tra log `traceroute` xem có hop nào in **2+ địa chỉ IP khác nhau trên cùng một dòng** không.
  - Nếu **có**: dùng `ip.ttl == <x>` khớp từng probe với từng IP trả lời, giải thích cơ chế **multipath / ECMP load balancing**.
  - Nếu **không có**: nêu rõ trong trace không xuất hiện hop này và giải thích ý nghĩa kỹ thuật nếu nó xảy ra (*các probe cùng TTL đi qua các đường cân bằng tải khác nhau nên chạm các router khác nhau ở cùng bước nhảy*).

### 4.4. Experiment 12 — ICMP Echo Probes (Step 2) (`5 điểm`)
*Filter gợi ý:* `ip.dst == 8.8.8.8 && icmp`, `icmp.type == 0`
- [ ] **Ý 12.1:** Xác định `ICMP Type` (`8` — Echo Request) và `ICMP Code` (`0`) của các probe trong Step 2. Liệt kê các trường thay đổi từ probe này sang probe kế tiếp (`IP TTL`, `ICMP Identifier` cố định hay đổi, `ICMP Sequence number` tăng dần).
  - 📸 *Khoanh đỏ trên ảnh:* `Type: 8`, `Code: 0`, `Identifier`, `Sequence number` trên 2 probe liên tiếp.
- [ ] **Ý 12.2:** Trace kết thúc như thế nào? `8.8.8.8` trả về bản tin gì (`ICMP Type 0, Code 0` — *Echo Reply*) và ở giá trị **`TTL`** bao nhiêu? Tính tổng số hop từ máy host tới `8.8.8.8`.
  - 📸 *Khoanh đỏ trên ảnh:* Gói `Echo (ping) reply` từ `8.8.8.8` và gói probe cuối cùng mang `TTL` tới được đích.
- [ ] **Ý 12.3:** Dành cho người dùng Windows: Giải thích lệnh `tracert` trên Windows tương ứng với lệnh `traceroute` nào trong 2 bước trên (`traceroute -I` — dùng ICMP Echo), và lý do tại sao **Step 1 (`traceroute -p 53`) không thể thực hiện bằng `tracert` trên Windows**.

### 4.5. Experiment 13 — UDP vs. ICMP Side by Side (`5 điểm`)
- [ ] **Ý 13.1:** Lập bảng so sánh đầy đủ giữa **Step 1 (UDP)** và **Step 2 (ICMP)** với đủ 5 hàng:
  - Số hop hiển thị (`Number of hops shown`)
  - Hop cuối cùng có trả lời (`Last hop that replied`)
  - Số dòng `* * *` (`Number of * lines`)
  - Tổng số probe đã gửi (`Total probes sent`)
  - Cách trace kết thúc (`How the trace ended`: chạm max hops 30 vs. nhận `Echo Reply` từ `8.8.8.8`)
- [ ] **Ý 13.2:** Trả lời: **UDP trace có chạm tới được `8.8.8.8` không?** Theo lý thuyết, kỳ vọng đích sẽ trả lời gì cho 1 UDP probe (vào cổng đóng -> `ICMP Port Unreachable Type 3 Code 3`, hoặc vào cổng mở `53` -> không có DNS payload hợp lệ), và thực tế quan sát được gì trong file bắt gói? Kết hợp bảng ở Experiment 10, chỉ ra **chính xác những probe nào đã thực sự chạm tới dịch vụ DNS (`port 53`) của `8.8.8.8`** và giải thích kết quả đó (*khi `DstPort = 53` thì `8.8.8.8` không trả `Port Unreachable` vì port 53 đang mở; hoặc gói payload traceroute sai định dạng DNS bị `8.8.8.8` lờ đi / drop nên traceroute hiện `* * *`*).
- [ ] **Ý 13.3:** Giải thích tại sao các router và firewall thường đối xử khác nhau giữa UDP probes (dễ bị lọc hoặc rate-limit trên dải port cao / port dịch vụ) và ICMP Echo probes. Nếu cần dò đường tới một **máy chủ DNS**, bạn sẽ chọn phương pháp nào và tại sao?

### 4.6. Nhiệm vụ Kiểm định Chéo (QA) & Đóng gói Nộp bài (đồng chủ trì `10 điểm Report Quality`)
- [ ] Kiểm tra 100% các công việc trong **Mục 5** bên dưới trước khi xuất file `.zip` nộp lên Moodle.

---

## 5. Checklist Kiểm Định Cuối Cùng Trước Khi Bấm Nộp (`10 điểm Report Quality & Submission Format`)

- [ ] **Kiểm tra thư mục `Package/`:**
  - Chỉ chứa **DUY NHẤT 2 file**: `Package/dns_udp_tcp.pcapng` và `Package/traceroute.pcapng`.
  - Đã xóa sạch (không đưa vào `Package/`) file `smtp-2026.pcapng`, mọi file ảnh `.png`, log `.txt`, hay file nháp `.docx`.
- [ ] **Kiểm tra khớp số Packet `No.` 100%:**
  - Mở `Package/dns_udp_tcp.pcapng` bằng Wireshark, đối chiếu ngẫu nhiên & toàn diện các số `No.` của Exp. 1–5 trong PDF -> khớp 100%.
  - Mở `smtp-2026.pcapng` bằng Wireshark (đã bật `Relative sequence numbers`), đối chiếu các số `No.` của Exp. 6–9 trong PDF -> khớp 100%.
  - Mở `Package/traceroute.pcapng` bằng Wireshark, đối chiếu các số `No.` của Exp. 10–13 trong PDF -> khớp 100%.
- [ ] **Kiểm tra chất lượng ảnh minh chứng & Console Log:**
  - **100% ảnh chụp** trong báo cáo PDF đều có **khung khoanh đỏ / highlight / mũi tên** chỉ đúng trường dữ liệu trả lời câu hỏi *(không có ảnh thô trơn)*.
  - Đầy đủ **console log** cho Part 1 (kể cả `set debug`) và Part 3 (kèm **tên OS + câu lệnh chính xác** cho cả Step 1 & Step 2).
  - Đủ 3 bảng tổng hợp bắt buộc: **Bảng so sánh UDP vs. TCP (Exp. 3)**, **Bảng lệnh/mã phản hồi SMTP (Exp. 8)**, **Bảng so sánh UDP vs. ICMP Traceroute (Exp. 13)** và **Bảng 6 probe đầu (Exp. 10)**.
- [ ] **Kiểm tra cấu trúc & tên file `.zip` nộp Moodle:**
  - Tên file ZIP: `StudentID1_StudentID2_StudentID3.zip` *(thay bằng MSSV thật của 3 thành viên)*.
  - Bên trong ZIP chỉ có **1 thư mục gốc duy nhất** trùng tên: `StudentID1_StudentID2_StudentID3/`.
  - Bên trong thư mục gốc đó chỉ có:
    1. `Package/dns_udp_tcp.pcapng`
    2. `Package/traceroute.pcapng`
    3. `StudentID1_StudentID2_StudentID3.pdf`
  - Chạy kiểm tra tự động bằng script nhóm (`scripts/check_submission.py`) ở chế độ chỉ đọc:
    - Soi thông số từng file capture: `python scripts/check_submission.py inspect Package/dns_udp_tcp.pcapng` và `python scripts/check_submission.py inspect Package/traceroute.pcapng`
    - Xác thực cấu trúc gói nén cuối cùng: `python scripts/check_submission.py verify-zip StudentID1_StudentID2_StudentID3.zip`
  - Đã giải nén thử file `.zip` sang một thư mục tạm khác và mở kiểm tra file `.pdf` cùng 2 file `.pcapng` hoạt động bình thường không lỗi font / hỏng archive.

---

## 6. 🎓 Sổ Tay Câu Hỏi Vấn Đáp & Đọc Chéo 15 Phút (Dành Cho Cả 3 Thành Viên)

> Mục tiêu: Trước khi nộp bài hoặc bảo vệ/vấn đáp, cả 3 thành viên đọc lướt 12 câu hỏi bản chất dưới đây để nắm chắc liên kết giữa lý thuyết mạng và bằng chứng thực tế trong gói tin của cả 3 phần.

| STT | Phần | Câu hỏi xoáy / Bản chất giảng viên hay hỏi | Đáp án cốt lõi ngắn gọn & Bằng chứng trong gói tin |
| :-: | :---: | :--- | :--- |
| **1** | **Part 1** | Tại sao DNS over TCP bắt buộc có trường `2-byte Length` đứng trước DNS Header còn DNS over UDP thì không? | Vì **TCP là luồng byte (byte stream)** không có ranh giới message tự nhiên nên bên nhận cần 2 byte `Length` (chỉ tính phần DNS message, không tính 2 byte prefix) để biết chính xác nơi kết thúc 1 thông điệp DNS; còn **UDP là message-oriented**, mỗi datagram đã là 1 bản tin DNS trọn vẹn. *(Bằng chứng: trường `Length` ngay trước `Transaction ID` trong gói TCP DNS ở Step 3).* |
| **2** | **Part 1** | Tại sao ở Step 5 Root Server trả về `RCODE = 0 (No error)` nhưng `nslookup` lại báo `"Can't find tuoitre.vn: No answer"`? | `RCODE = 0` nghĩa là gói truy vấn hợp lệ và server xử lý thành công, nhưng Root Server chỉ trả về **referral** (`Authority RRs > 0`, `Additional RRs > 0`, **`Answer RRs = 0`**). Vì không có bản ghi `A` của `tuoitre.vn` trong mục `Answers` và `nslookup` chỉ gửi 1 truy vấn không tự đi hỏi tiếp TLD server `.vn`, nên `nslookup` báo `No answer`. *(Bằng chứng: Flags `RCODE = 0`, `Answer RRs = 0` trong TCP Response Step 5 + output `set debug`).* |
| **3** | **Part 1** | Sự khác biệt giữa *Recursive* (`8.8.8.8`) và *Iterative* (Root Server) thể hiện qua cặp cờ `RD` và `RA` như thế nào? | **`RD` (*Recursion Desired*)** do client đặt (`1` khi muốn nhờ server hỏi hộ); **`RA` (*Recursion Available*)** do server trả về. Với `8.8.8.8` (Step 2): `RD=1, RA=1` và trả thẳng IP `tuoitre.vn`. Với Root Server (Step 5): dù client gửi `RD=1`, Root Server luôn trả **`RA=0`** (từ chối đệ quy) và chỉ đưa *referral* trỏ tới `.vn` để client tự đi hỏi tiếp. *(Bằng chứng: nhánh `Flags` của Response ở Step 2 vs. Step 5).* |
| **4** | **Part 1** | *Glue Records* (`A`/`AAAA` trong mục Additional) là gì, vì sao bắt buộc phải có và tại sao làm gói UDP vượt ngưỡng 512 bytes? | *Glue records* là các bản ghi `A`/`AAAA` đi kèm trong mục `Additional` cho biết sẵn IP của các nameserver TLD `.vn` (như `a.dns.vn`), giúp phá vỡ **vòng lặp phụ thuộc (*chicken-and-egg*)** khi bản thân tên nameserver lại nằm trong chính zone `.vn` đang cần tìm. Do phải nhét hàng loạt bản ghi `NS` + `A`/`AAAA` vào cùng 1 gói, tổng kích thước bản tin vượt trần **512 bytes** của UDP DNS cổ điển (RFC 1035), buộc server gắn **`TC=1`**. *(Bằng chứng: mục `Authority` + `Additional` trong `set debug` / TCP Response Step 5).* |
| **5** | **Part 1** | Dùng `set vc` (DNS over TCP) có giúp bảo mật/ẩn tên miền truy vấn khỏi kẻ nghe lén không? DoT và DoH khắc phục bằng cách nào (port mấy)? | **Không.** DNS over TCP truyền hoàn toàn dưới dạng **plaintext** giống hệt UDP — Wireshark vẫn đọc rõ `tuoitre.vn` và câu trả lời. Để chống nghe lén/giả mạo, cần mã hóa kênh truyền bằng **DoT (*DNS over TLS*, port `853`)** bọc bản tin DNS trong phiên TLS, hoặc **DoH (*DNS over HTTPS*, port `443`)** gửi truy vấn DNS bên trong lưu lượng HTTPS được mã hóa TLS. *(Bằng chứng: Packet Bytes/Details của gói TCP DNS ở Step 3 vẫn hiển thị rõ `tuoitre.vn`).* |
| **6** | **Part 2** | Trong SMTP, tại sao server lại gửi gói ứng dụng đầu tiên (`220`) thay vì client, và tại sao client `ACK = 50` dù payload `220` chỉ dài `49 bytes`? | Theo chuẩn **SMTP (RFC 5321)**, ngay sau khi TCP 3-way handshake xong, **server chủ động gửi greeting banner `220 ...` trước** để báo sẵn sàng nhận phiên giao dịch. Trong `smtp-2026.pcapng` (với `Relative sequence numbers`), cờ **`SYN` của server ở bước `SYN-ACK` tiêu tốn 1 sequence number ảo (`seq = 0`)**, nên payload `220` bắt đầu từ `seq = 1` và dài `49 bytes` (`1..49`) → client gửi **`ACK = 1 + 49 = 50`** (còn `Seq = 1` của client là do `SYN` của client cũng tốn seq `0`). *(Bằng chứng: TCP `SYN-ACK`, gói `220` (`Len=49`), và gói `ACK` kế tiếp có `Ack=50, Seq=1`).* |
| **7** | **Part 2** | Phân biệt *SMTP Envelope* (`MAIL FROM` / `RCPT TO`) và *Message Header* (`From:` / `To:`) — kẻ giả mạo email (spoofing) lợi dụng điểm này ra sao? | **Envelope** (`MAIL FROM`, `RCPT TO`) là dữ liệu điều khiển ở tầng giao dịch SMTP để máy chủ định tuyến và giao thư tới đúng hộp thư nhận; **Message Header** (`From:`, `To:`) nằm bên trong phần thân sau lệnh `DATA` và là thông tin trình đọc mail hiển thị cho người dùng. Vì SMTP không bắt buộc hai cặp này phải khớp nhau, kẻ tấn công có thể dùng `MAIL FROM` hợp lệ/khác hẳn nhưng giả mạo dòng **`From:`** trong Message Header để lừa người nhận (email spoofing) nếu thiếu SPF/DKIM/DMARC. *(Bằng chứng: so sánh trực tiếp trong `Follow → TCP Stream`).* |
| **8** | **Part 2** | Làm sao máy chủ SMTP biết bức thư sau lệnh `DATA` đã kết thúc khi nó bị chia nhỏ thành nhiều TCP segment? | Sau khi server trả `354`, mọi byte client gửi đều được coi là nội dung thư cho tới khi server nhận được chuỗi kết thúc chuẩn là một dòng chỉ chứa **duy nhất 1 dấu chấm**: **`<CRLF>.<CRLF>`** (mã hex `0d 0a 2e 0d 0a`). Lúc đó server mới xác nhận nhận trọn vẹn thư bằng mã `250`. *(Bằng chứng: gói cuối của phần thân thư chứa `0d 0a 2e 0d 0a` và gói tái lắp ráp `imf` tương ứng trong `smtp-2026.pcapng`).* |
| **9** | **Part 2** | Trong `smtp-2026.pcapng`, làm sao chứng minh gói `14` không hề bị mất dù gói `15` bị báo `[TCP Retransmission]` và gói `17` báo `[TCP Dup ACK]`? | Soi cặp TCP Timestamp **`TSval`** và **`TSecr`**: **gói `16`** là `ACK` xác nhận đúng phần dữ liệu của gói `14` và mang **`TSecr` khớp với `TSval` của gói `14`** — chứng tỏ gói `14` đã tới đích an toàn (chỉ là `ACK` về muộn hơn RTO khiến bên gửi phát lại gói `15`). Khi gói phát lại **`15`** đến nơi, bên nhận phát hiện trùng dữ liệu nên trả về **`[TCP Dup ACK]` ở gói `17`** có **`TSecr` phản chiếu `TSval` của gói `15`**. *(Bằng chứng: mở rộng nhánh `Timestamps` ở các gói `14, 15, 16, 17`).* |
| **10** | **Part 3** | Tại sao khi lọc `dns` ở Part 3 (`traceroute -p 53`), Wireshark lại hiện một số gói UDP probe là `DNS [Malformed Packet]`? | Wireshark tự động kích hoạt bộ giải mã (*dissector*) **DNS** dựa trên **well-known port `53`** (`DstPort == 53` hoặc `SrcPort == 53`). Tuy nhiên payload bên trong UDP probe của `traceroute` chỉ là dữ liệu đệm giả (padding/pattern) chứ không phải cấu trúc DNS header hợp lệ, nên khi Wireshark cố giải mã theo chuẩn DNS sẽ báo **`[Malformed Packet: DNS]`**. *(Bằng chứng: filter `dns` trên `traceroute.pcapng`).* |
| **11** | **Part 3** | Router trung gian khi hủy gói vì `TTL=0` sẽ nhét những gì vào bên trong gói `ICMP Time Exceeded (Type 11, Code 0)`, và `traceroute` dùng nó để ghép cặp Probe ↔ Reply như thế nào? | Theo RFC 792, router nhét **IP Header gốc (20 bytes) + ít nhất 8 bytes đầu của phần payload gốc** (đủ chứa **`SrcPort` & `DstPort`** của UDP probe, hoặc **`Identifier` & `Sequence Number`** của ICMP Echo probe) vào trong thân gói `ICMP Type 11, Code 0`. Nhờ trích xuất đúng cặp Port (hoặc ID/Seq) lồng bên trong gói ICMP trả về, `traceroute` ghép khớp chính xác phản hồi đó ứng với gói probe nào để đo `RTT` và gắn vào đúng hop `TTL`. *(Bằng chứng: mở rộng lớp IP/UDP lồng bên trong gói `icmp.type == 11`).* |
| **12** | **Part 3** | Tại sao `traceroute -I 8.8.8.8` nhận được `Echo Reply` từ đích, còn `traceroute -p 53 8.8.8.8` khi chạm port `53` của `8.8.8.8` hoặc dải port cao lại có thể bị `* * *`? | Với **ICMP (`-I`)**, `8.8.8.8` hỗ trợ ping nên trả thẳng `ICMP Echo Reply (Type 0, Code 0)` và kết thúc trace gọn gàng. Với **UDP (`-p 53`)**, khi probe tăng `DstPort` qua nhiều cổng cao hoặc chạm đúng **cổng mở `53`** (dịch vụ DNS đang lắng nghe): nếu vào **cổng mở `53`** với payload rác không phải DNS hợp lệ, `8.8.8.8` im lặng bỏ qua (không trả `Port Unreachable Type 3 Code 3`); còn các probe vào dải cổng cao/UDP thường bị firewall dọc đường hoặc chính `8.8.8.8` lọc/rate-limit → `traceroute` đợi hết timeout nên in **`* * *`**. *(Bằng chứng: đối chiếu bảng Exp. 10 & Exp. 13 cùng `icmp.type == 0` vs `icmp.type == 3`).* |
