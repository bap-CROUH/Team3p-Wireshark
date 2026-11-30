<div align="center">

# 🦈 Wireshark Network Analysis — DNS, SMTP & Traceroute

### Đồ Án 2 Môn Mạng Máy Tính — HK1 2026–2027 (Phân Tích Giao Thức Mạng Thực Chiến)

[![Wireshark](https://img.shields.io/badge/Tool-Wireshark_4.x-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)](https://www.wireshark.org/)
[![Part 1](https://img.shields.io/badge/Part_1-DNS_UDP_vs_TCP_(36_pts)-1E88E5?style=for-the-badge)](#quy-trinh-part1)
[![Part 2](https://img.shields.io/badge/Part_2-SMTP_Analysis_(27_pts)-8E24AA?style=for-the-badge)](#quy-trinh-part2)
[![Part 3](https://img.shields.io/badge/Part_3-Traceroute_UDP_vs_ICMP_(27_pts)-43A047?style=for-the-badge)](#quy-trinh-part3)
[![Score](https://img.shields.io/badge/Total_Grade-100_Points-F57C00?style=for-the-badge)](#barem)

**Đồ Án 2 Môn Mạng Máy Tính — HK1 2026–2027 — Nhóm `Team3p-Wireshark` (3 thành viên)**  
📦 Repository: [`github.com/bap-CROUH/Team3p-Wireshark`](https://github.com/bap-CROUH/Team3p-Wireshark)

[🎯 Barem 100 Điểm](#barem) •
[🏗️ Tổ Chức Nhóm & Thư Mục](#to-chuc) •
[⚠️ 6 Lưu Ý Sống Còn](#luu-y-song-con) •
[🌐 Part 1: DNS](#quy-trinh-part1) •
[✉️ Part 2: SMTP](#quy-trinh-part2) •
[🛰️ Part 3: Traceroute](#quy-trinh-part3) •
[📸 Quy Tắc & Công Cụ QA](#quy-tac-nhom)

</div>

---

## ✨ Tổng Quan 3 Phần Của Dự Án

Dự án thực hiện phân tích sâu hành vi tầng Ứng dụng (`DNS`, `SMTP`) và tầng Giao vận / Mạng (`UDP`, `TCP`, `IP`, `ICMP`) qua công cụ **Wireshark**, tổng hợp thành hồ sơ kỹ thuật **100 điểm** gồm 3 phần thực nghiệm và chuẩn đóng gói nộp bài:

- 🌐 **Part 1 — DNS over UDP vs. DNS over TCP (`36 điểm`):** Truy vấn cùng một tên miền `tuoitre.vn` bằng `nslookup` tương tác qua 3 kịch bản: *(1)* UDP thông thường tới `8.8.8.8`, *(2)* ép sử dụng TCP bằng `set vc`, và *(3)* truy vấn trực tiếp Root Name Server nhận phản hồi bị cắt gói (`TC=1`) khiến client tự động fallback sang TCP. Xuất file **`Package/dns_udp_tcp.pcapng`** và trả lời **Experiments 1–5**.
- ✉️ **Part 2 — Phân Tích Giao Thức SMTP (`27 điểm`):** Phân tích file bắt gói có sẵn **`smtp-2026.pcapng`** (bắt tay 3 bước TCP & `MSS`, `Relative Sequence / ACK Numbers`, toàn bộ hội thoại lệnh/mã phản hồi SMTP, phân biệt *Envelope* vs. *Message Header*, tái lắp ráp IMF, phân tích gói *TCP Retransmission* & *Duplicate ACK* dựa trên `TSecr`, và quá trình đóng kết nối `FIN`). Trả lời **Experiments 6–9**.
- 🛰️ **Part 3 — Traceroute: UDP Probes vs. ICMP Probes (`27 điểm`):** Dò đường tới `8.8.8.8` bằng hai phương pháp: **UDP Probes** (`traceroute -n -p 53 8.8.8.8`) và **ICMP Echo Probes** (`sudo traceroute -n -I 8.8.8.8` / `tracert -d 8.8.8.8`), giải mã gói copy bên trong `ICMP Time Exceeded` / `Destination Unreachable`, xử lý hop `* * *` và đối chiếu sự khác biệt giữa tường lửa/router với hai loại probe. Xuất file **`Package/traceroute.pcapng`** và trả lời **Experiments 10–13**.
- 📑 **Report Quality & Submission Format (`10 điểm`):** Bố cục báo cáo PDF rõ ràng, dùng đúng thuật ngữ mạng, mọi ảnh chụp đều khoanh vùng/highlight rõ trường dữ liệu trả lời câu hỏi, khớp 100% số thứ tự packet (`No.`) với file `.pcapng` trong `Package/` và tuân thủ tuyệt đối cấu trúc file ZIP nộp bài.

---

<a id="barem"></a>
## 1. 🎯 Barem Chấm Điểm Chi Tiết 100 Điểm (16 Đầu Mục Gốc)

| # | Hạng mục chấm điểm (Đề bài gốc) | Điểm | Thành viên phụ trách | Đầu ra bắt buộc |
| :-: | :--- | :-: | :--- | :--- |
| **01** | **P1 · Packet Capture & Console Log** | `6` | **TV1** (`part1-dns`) | `Package/dns_udp_tcp.pcapng` đủ UDP, forced TCP, truncated UDP & TCP retry; full console log (gồm `set debug`) trong báo cáo. |
| **02** | **P1 · DNS over UDP (Exp. 1)** | `7` | **TV1** (`part1-dns`) | Đúng port dịch vụ & vai trò client/server, trường Header, mã hóa nhãn tên miền, flags, Resource Record, kích thước UDP & thời gian phản hồi. |
| **03** | **P1 · Forced DNS over TCP (Exp. 2)** | `7` | **TV1** (`part1-dns`) | Đúng TCP handshake, server port, trường `2-byte Length` prefix, connection teardown và so sánh bản tin DNS với Exp. 1. |
| **04** | **P1 · UDP vs. TCP Comparison (Exp. 3)** | `6` | **TV1** (`part1-dns`) | Bảng so sánh chính xác số packets, total bytes on wire, header bytes, thời gian và giải thích overhead của TCP. |
| **05** | **P1 · Truncation & Fallback (Exp. 4)** | `6` | **TV1** (`part1-dns`) | Truy vấn root server (`.` và `a.root-servers.net`), chuỗi gói & timestamp, phân tích `TC/AA/RA`, recursive vs. iterative, so sánh forced TCP vs. fallback. |
| **06** | **P1 · Referral & Reflection (Exp. 5)** | `4` | **TV1** (`part1-dns`) | Đọc đúng referral, các loại RR & glue records (`NS`, `A`, `AAAA`), giải thích vượt ngưỡng `512-byte` UDP và thảo luận bảo mật DoT/DoH. |
| **07** | **P2 · Connection & Ports (Exp. 6)** | `6` | **TV2** (`part2-smtp`) | Đúng port server/client, giao vận TCP, các gói 3-way handshake, giá trị `MSS` hai phía và xác định bên gửi thông điệp ứng dụng trước (`220`). |
| **08** | **P2 · Sequence & ACK Numbers (Exp. 7)** | `6` | **TV2** (`part2-smtp`) | Đúng số `ACK` cho gói `220`, giải thích 1 byte `SYN`, kiểm chứng `next seq = seq + len` cho cả `HELO` và `250` theo hai chiều. |
| **09** | **P2 · SMTP Dialogue & Security (Exp. 8)** | `9` | **TV2** (`part2-smtp`) | Đúng số lượng gói `tcp.len > 0`, bảng lệnh/mã phản hồi, ý nghĩa nhóm `2xx/3xx/4xx/5xx`, Envelope vs. Header, dấu kết thúc `.` (`CRLF.CRLF`), gói `IMF` & bảo mật `STARTTLS`/Submission. |
| **10** | **P2 · Retransmission & Teardown (Exp. 9)** | `6` | **TV2** (`part2-smtp`) | Xác định đúng nhãn Wireshark ở gói `15` & `17`, đối chiếu gói gốc, phân tích `ACK`/`TSecr` gói `16–17` chứng minh gói `14` chưa mất, và chuỗi `FIN/ACK`. |
| **11** | **P3 · Packet Capture & Console Log** | `5` | **TV3** (`part3-traceroute`) | `Package/traceroute.pcapng` chứa cả Step 1 (UDP) & Step 2 (ICMP); log console kèm tên OS và câu lệnh chính xác trong báo cáo. |
| **12** | **P3 · UDP Probes (Exp. 10)** | `6` | **TV3** (`part3-traceroute`) | IP host nguồn, bảng `TTL/SrcPort/DstPort/Len` 6 probe đầu, số probe & TTL trước phản hồi đầu, đối chiếu `man traceroute` `-p`, giải thích các probe bị Wireshark decode nhầm thành DNS. |
| **13** | **P3 · Time Exceeded Replies (Exp. 11)** | `6` | **TV3** (`part3-traceroute`) | Đúng ICMP Type/Code ở hop 1 & 3, đối chiếu probe-reply qua payload copy, tính `RTT`, ảnh bằng chứng cho hop `* * *` (`icmp.type == 3` / rỗng), giải thích multipath/load balancing. |
| **14** | **P3 · ICMP Probes (Exp. 12)** | `5` | **TV3** (`part3-traceroute`) | Đúng ICMP Type/Code probe (`8/0`), trường thay đổi (`TTL`, `Identifier`, `Seq`), gói kết thúc từ `8.8.8.8` (`Echo Reply`), số hop và đối chiếu `tracert` trên Windows. |
| **15** | **P3 · UDP vs. ICMP Comparison (Exp. 13)** | `5` | **TV3** (`part3-traceroute`) | Bảng so sánh Step 1 vs. Step 2 (số hop, hop cuối trả lời, số dòng `*`, tổng probe, cách kết thúc) và giải thích sự khác biệt xử lý của router/firewall. |
| **16** | **Report Quality & Submission Format** | `10` | **TV2** (Biên tập PDF)<br>**TV3** (QA & ZIP) | Bố cục khoa học, thuật ngữ chính xác, mọi ảnh đều có khoanh vùng bằng chứng & khớp `No.`; cấu trúc `.zip`, thư mục và tên `.pdf` chuẩn 100%. |
| | **Tổng cộng** | **`100`** | **3 Thành viên** | **1 file `.zip` chứa đúng `Package/` (2 `.pcapng`) + 1 file báo cáo `.pdf`** |

---

<a id="to-chuc"></a>
## 2. 🏗️ Tổ Chức Nhóm 3 Thành Viên, Nhánh Git & Cấu Trúc Thư Mục

> [!TIP]
> **Chiến lược chia việc cân bằng khối lượng:**
> - **TV1** tập trung toàn lực vào **Part 1 (36 điểm)** vì phải tự thiết lập WSL, chạy nhiều bước `nslookup` nhạy cảm (kể cả `set debug` + xử lý truncation) và phân tích sâu 5 Experiments.
> - **TV2** phụ trách **Part 2 (27 điểm)** — dùng sẵn file `smtp-2026.pcapng` nên tiết kiệm thời gian bắt gói — bù lại sẽ **chủ trì Biên tập & Dàn trang Báo cáo PDF tổng hợp** (`10 điểm Report Quality`).
> - **TV3** phụ trách **Part 3 (27 điểm)** — chạy traceroute + phân tích 4 Experiments — đồng thời **chủ trì Kiểm định chéo (QA) & Đóng gói ZIP nộp bài** (`10 điểm Report Quality`).

```mermaid
flowchart TB
    subgraph TEAM["👥 Phân Nhánh Git Làm Việc — Team3p-Wireshark"]
        B1["🌿 Nhánh: part1-dns | TV1 — DNS UDP vs. TCP (36đ)"]
        B2["🌿 Nhánh: part2-smtp | TV2 — SMTP Analysis (27đ) + Biên tập PDF"]
        B3["🌿 Nhánh: part3-traceroute | TV3 — Traceroute (27đ) + QA & ZIP"]
    end

    subgraph MAIN["🚀 Nhánh Chính: main (Tài liệu & Bằng chứng đã QA)"]
        PKG["📦 Package/ (dns_udp_tcp.pcapng + traceroute.pcapng)"]
        DOCS["📄 docs/ (console_logs + screenshots + report)"]
    end

    subgraph SUBMIT["🎓 Gói Nộp Bài Moodle (10đ Format)"]
        ZIP["🗜️ StudentID1_StudentID2_StudentID3.zip (Package/ + Báo cáo .pdf)"]
    end

    B1 -->|"PR & Review"| MAIN
    B2 -->|"PR & Review"| MAIN
    B3 -->|"PR & Review"| MAIN
    PKG & DOCS -->|"TV3 kiểm định chéo"| ZIP

    classDef p1Style fill:#E3F2FD,stroke:#1E88E5,stroke-width:2px,color:#1A202C
    classDef p2Style fill:#F3E5F5,stroke:#8E24AA,stroke-width:2px,color:#1A202C
    classDef p3Style fill:#E8F5E9,stroke:#43A047,stroke-width:2px,color:#1A202C
    classDef mainStyle fill:#FFF8E1,stroke:#F9A825,stroke-width:2px,color:#1A202C
    classDef zipStyle fill:#FFEBEE,stroke:#E53935,stroke-width:2px,color:#1A202C

    class B1 p1Style
    class B2 p2Style
    class B3 p3Style
    class PKG,DOCS mainStyle
    class ZIP zipStyle
```

### 📂 2.1. Cây thư mục Repo làm việc (`Team3p-Wireshark/`)

```text
Team3p-Wireshark/
├── Package/                                 # Chứa ĐÚNG 2 file capture dùng cho gói nộp cuối cùng
│   ├── dns_udp_tcp.pcapng                   # [TV1] Bắt gói toàn bộ phiên nslookup Part 1 (Steps 1–5)
│   └── traceroute.pcapng                    # [TV3] Bắt gói cả 2 lệnh traceroute Part 3 (Step 1 + Step 2)
│
├── docs/                                    # Hồ sơ làm việc nội bộ của nhóm (không bỏ vào Package/)
│   ├── TODO_LIST.md                         # Kế hoạch 4 giai đoạn, Checklist 13 Exp. & 12 câu hỏi vấn đáp
│   ├── KeHoach_DoAn_Wireshark.xlsx          # Bảng tiến độ Excel 5 Sheet kèm lưu ý & câu hỏi vấn đáp
│   ├── console_logs/                        # File .txt lưu nguyên văn output terminal Part 1 & Part 3
│   ├── screenshots/                         # Ảnh chụp Wireshark ĐÃ KHOANH ĐỎ / HIGHLIGHT trường dữ liệu
│   │   ├── part1/                           # Ảnh minh chứng Experiments 1–5
│   │   ├── part2/                           # Ảnh minh chứng Experiments 6–9
│   │   └── part3/                           # Ảnh minh chứng Experiments 10–13
│   └── report/                              # Khung nháp độc lập (tránh Git conflict) & file PDF tổng hợp
│       ├── part1_draft.md                   # [TV1] Khung nháp chi tiết Part 1 (kèm bảng mẫu Exp. 3)
│       ├── part2_draft.md                   # [TV2] Khung nháp chi tiết Part 2 (kèm bảng mẫu Exp. 8)
│       └── part3_draft.md                   # [TV3] Khung nháp chi tiết Part 3 (kèm bảng mẫu Exp. 10, 13)
│
├── scripts/                                 # Công cụ hỗ trợ kiểm định tự động (không bỏ vào Package/)
│   └── check_submission.py                  # Script Python dùng tshark soi .pcapng & kiểm tra cấu trúc .zip
│
├── .gitignore                               # Bỏ qua file rác OS, file khóa Office (~$*), cache, *.tmp/*.bak
└── README.md                                # Tài liệu điều phối & hướng dẫn kỹ thuật chuẩn dự án
```

### 📦 2.2. Cây thư mục Gói ZIP nộp bài bắt buộc (Chuẩn Đề Bài)

```text
StudentID1_StudentID2_StudentID3.zip
└── StudentID1_StudentID2_StudentID3/
    ├── Package/
    │   ├── dns_udp_tcp.pcapng          ← Part 1
    │   └── traceroute.pcapng           ← Part 3
    └── StudentID1_StudentID2_StudentID3.pdf    ← Báo cáo kỹ thuật hoàn chỉnh
```

> [!CAUTION]
> **Quy định cứng về thư mục `Package/` khi nộp bài:**
> - Thư mục `Package/` **CHỈ** chứa đúng 2 file: `dns_udp_tcp.pcapng` (Part 1) và `traceroute.pcapng` (Part 3).
> - **TUYỆT ĐỐI KHÔNG** bỏ `smtp-2026.pcapng` (file đề cho sẵn, đề bài quy định không nộp lại), file ảnh `.png`, log `.txt`, hay bất kỳ file rác nào khác vào `Package/`.
> - Thay `StudentID1_StudentID2_StudentID3` bằng MSSV thực tế của 3 thành viên, nối với nhau bằng dấu gạch dưới `_`.

---

## 3. 🛠️ Hướng Dẫn Môi Trường, Quy Trình Bắt Gói & Bộ Lọc Chuẩn

<a id="luu-y-song-con"></a>
### ⚠️ Sáu Lưu Ý Sống Còn Tránh Mất Điểm Oan

> [!CAUTION]
> **Đọc kỹ 6 cái bẫy dễ mất điểm nhất trước khi bắt gói, chụp ảnh hay đóng gói nộp bài:**

| # | Cạm bẫy dễ mất điểm | Quy tắc bắt buộc để không mất điểm oan |
| :-: | :--- | :--- |
| **1** | **Ảnh chụp không khoanh vùng = `0 điểm` bằng chứng** | MỌI screenshot đưa vào báo cáo **bắt buộc phải vẽ khung đỏ / mũi tên / highlight** trực tiếp vào trường dữ liệu trả lời câu hỏi, đặt kèm đoạn **console log** và ghi rõ số **`No.`** tương ứng. |
| **2** | **Cấm dùng `nslookup` / `tracert` mặc định của Windows cho các bước bắt buộc Linux/WSL** | **Part 1** (`nslookup` Windows không tự retry TCP ổn định khi `TC=1`) và **Part 3 Step 1** (`tracert` không có cờ UDP `-p 53`) **bắt buộc chạy trên WSL (Ubuntu) / Linux / macOS**. *(Lưu ý trên WSL 2: hop 1 là virtual gateway của máy host Windows; trong Wireshark cần chọn đúng interface có lưu lượng ra `8.8.8.8` giữa Wi-Fi/Ethernet và `vEthernet (WSL)`).* |
| **3** | **Khóa cứng file `.pcapng` trước khi ghi số `No.` (Cấm *Export Specified Packets*)** | Mọi số `No.` trích dẫn trong PDF phải khớp 100% với file trong `Package/`. **Tuyệt đối không** dùng *File → Export Specified Packets* để cắt lọc gói sau khi đã chụp ảnh, vì thao tác đó đánh số lại toàn bộ cột `No.` từ `1` làm lệch toàn bộ trích dẫn. |
| **4** | **Bật `Relative sequence numbers` trước khi phân tích Part 2** | Trước khi mở hoặc đọc `smtp-2026.pcapng`, vào `Edit → Preferences → Protocols → TCP` và bật tick cả **`Analyze TCP sequence numbers`** lẫn **`Relative sequence numbers`** (bắt buộc để khớp giá trị `Ack = 50`, `Seq = 1` ở Exp. 7). |
| **5** | **Gõ lại `set type=a` trước Step 5 (Part 1) & thêm `-n` / `-d` (Part 3)** | Quên gõ `set type=a` sau Step 4 sẽ khiến Step 5 gửi nhầm truy vấn `NS` thay vì `A`; quên cờ `-n` (Linux/WSL/macOS) hoặc `-d` (Windows) khi chạy traceroute sẽ sinh hàng chục gói `PTR` phân giải ngược làm rác file capture. |
| **6** | **Thư mục `Package/` sạch tuyệt đối khi nén `.zip`** | Thư mục `Package/` chỉ chứa **ĐÚNG 2 file**: `dns_udp_tcp.pcapng` và `traceroute.pcapng`. Tuyệt đối **KHÔNG** bỏ `smtp-2026.pcapng`, `.gitkeep`, ảnh `.png`, log `.txt` hay file nháp vào `Package/`. |

---

<a id="quy-trinh-part1"></a>
### 🌐 3.1. Part 1 — DNS over UDP vs. DNS over TCP (`dns_udp_tcp.pcapng`)

1. **Xóa DNS cache cục bộ trước khi bắt gói:**
   - Windows: `ipconfig /flushdns`
   - Linux / WSL: `resolvectl flush-caches` *(nếu bật `systemd-resolved`)*
   - macOS: `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`
2. **Mở Wireshark** trên giao diện mạng đang hoạt động (**không đặt Capture Filter**).
3. **Chạy lần lượt từng dòng phiên `nslookup` tương tác** (chép toàn bộ log console gồm cả kết quả `set debug` vào `docs/console_logs/`):

```text
Step 1  nslookup
        > server 8.8.8.8
Step 2  > tuoitre.vn                       ← UDP thông thường
Step 3  > set vc
        > tuoitre.vn                       ← Ép DNS over TCP (virtual circuit)
        > set novc
Step 4  > set type=ns
        > .
        > set type=a
        > a.root-servers.net               ← Hoặc 1 root server bất kỳ từ danh sách trên
Step 5  > server <IP address of that root server>
        > tuoitre.vn                       ← UDP bị TC=1 -> Tự động retry qua TCP
        > set debug
        > tuoitre.vn
        > exit
```

> [!NOTE]
> **Lưu ý dễ mất điểm ở Step 5:** Phải gõ lại `set type=a` trước Step 5, nếu không `nslookup` vẫn giữ `type=NS` từ Step 4. Sau Step 5 trên Linux/macOS sẽ thấy dòng `;; Truncated, retrying in TCP mode.` và `*** Can't find tuoitre.vn: No answer`.

4. **Dừng bắt gói** và lưu toàn bộ vào `Package/dns_udp_tcp.pcapng`.
5. **Bộ lọc Wireshark Display Filters cho Part 1:**

| Mục đích lọc | Display Filter |
| :--- | :--- |
| Toàn bộ lưu lượng DNS | `dns` |
| Chỉ các truy vấn/phản hồi tên miền `tuoitre.vn` | `dns.qry.name == "tuoitre.vn"` |
| DNS chạy trên UDP | `dns && udp` |
| DNS chạy trên TCP | `dns && tcp` |
| Tìm gói `SYN` mở kết nối tới port DNS `53` | `tcp.flags.syn == 1 && tcp.port == 53` |
| Gói phản hồi UDP bị cắt (`TC = 1`) | `dns.flags.truncated == 1` |
| Xem trọn vẹn 1 luồng TCP DNS | `tcp.stream eq <N>` |

---

<a id="quy-trinh-part2"></a>
### ✉️ 3.2. Part 2 — Phân Tích Giao Thức SMTP (`smtp-2026.pcapng`)

1. Mở file đề cho sẵn `smtp-2026.pcapng` trong Wireshark *(lưu ý: file này **không** đưa vào thư mục `Package/` nộp bài)*.
2. **Cấu hình bắt buộc trước khi đọc số Sequence / ACK:**
   Vào **`Edit → Preferences → Protocols → TCP`** và **bật tick cả 2 tùy chọn**:
   - ✅ `Analyze TCP sequence numbers`
   - ✅ `Relative sequence numbers`
3. Kết hợp chuột phải vào gói tin chọn **`Follow → TCP Stream`** và các **Display Filters** sau để trả lời **Experiments 6–9**:

| Mục đích lọc | Display Filter |
| :--- | :--- |
| Toàn bộ lưu lượng SMTP | `smtp` |
| Các gói TCP có mang payload dữ liệu (dùng cho Exp. 8) | `tcp.len > 0` |
| Chỉ các lệnh SMTP từ client (`HELO`, `MAIL`, `RCPT`, `DATA`, `QUIT`...) | `smtp.req.command` |
| Chỉ các mã phản hồi SMTP từ server (`220`, `250`, `354`, `221`...) | `smtp.response.code` |
| Gói chứa nội dung thư đã tái lắp ráp (*Internet Message Format*) | `imf` |
| Các gói bị Wireshark gắn cờ bất thường (*Retransmission*, *Dup ACK*...) | `tcp.analysis.flags` |
| Các gói cờ `FIN` đóng kết nối | `tcp.flags.fin == 1` |

---

<a id="quy-trinh-part3"></a>
### 🛰️ 3.3. Part 3 — Traceroute: UDP Probes vs. ICMP Probes (`traceroute.pcapng`)

1. **Mở Wireshark** trên giao diện mạng đang hoạt động (**không đặt Capture Filter**).
2. **Chạy tuần tự Step 1 và Step 2** trong cùng một phiên bắt gói, chờ mỗi lệnh chạy xong hẳn rồi mới chạy lệnh tiếp theo *(khuyến nghị thêm `-n` trên Linux/macOS/WSL hoặc `-d` trên Windows để tắt reverse-DNS lookup, tránh hàng chục gói truy vấn `PTR` làm nhiễu capture)*:

```bash
# Step 1 — UDP Probes (chạy trên Linux, macOS hoặc WSL Ubuntu)
traceroute -n -p 53 8.8.8.8

# Step 2 — ICMP Echo Probes (chọn 1 lệnh phù hợp OS và ghi rõ trong báo cáo)
sudo traceroute -n -I 8.8.8.8        # Linux / WSL (cần sudo để dùng raw ICMP socket)
traceroute -n -I 8.8.8.8             # macOS
tracert -d 8.8.8.8                   # Windows (tương đương ICMP Echo)
```

3. **Dừng bắt gói** và lưu toàn bộ vào `Package/traceroute.pcapng`. Lưu toàn bộ terminal output (kèm OS và câu lệnh chính xác) vào `docs/console_logs/`.
4. **Bộ lọc Wireshark Display Filters cho Part 3:**

| Mục đích lọc | Display Filter |
| :--- | :--- |
| Các gói UDP probe gửi tới `8.8.8.8` | `ip.dst == 8.8.8.8 && udp` |
| Các gói ICMP Echo probe gửi tới `8.8.8.8` | `ip.dst == 8.8.8.8 && icmp` |
| Gói phản hồi hết TTL (*Time Exceeded*) | `icmp.type == 11` |
| Gói phản hồi không tới đích / đóng cổng (*Destination / Port Unreachable*) | `icmp.type == 3` · `icmp.code == 3` |
| Gói phản hồi kết thúc từ `8.8.8.8` cho ICMP probe (*Echo Reply*) | `icmp.type == 0` |
| Lọc toàn bộ probe có giá trị TTL cụ thể (kiểm tra hop `* * *` hoặc multipath) | `ip.ttl == <x>` |
| Kiểm tra các probe bị Wireshark giải mã nhầm thành DNS (Exp. 10) | `dns` |

---

<a id="quy-tac-nhom"></a>
## 4. 📸 Quy Tắc Chụp Màn Hình & Phối Hợp Git Nhóm

### 4.1. Quy tắc bắt buộc cho ảnh chụp bằng chứng (Screenshots)
1. **Khoanh vùng rõ ràng:** Mọi ảnh chụp đưa vào báo cáo **bắt buộc phải vẽ khung đỏ / mũi tên / highlight** chỉ thẳng vào trường dữ liệu hoặc giá trị đang dùng để trả lời câu hỏi *(ví dụ: `Transaction ID`, bit cờ `TC=1`, `2-byte Length`, `MSS`, `TSecr`, `SMTP reply code 220`, payload IP/UDP copy bên trong gói ICMP)*. **Ảnh chụp không đánh dấu = không được tính điểm bằng chứng.**
2. **Kèm ngữ cảnh đồng bộ:** Bên cạnh mỗi cụm ảnh minh chứng, luôn dán **đoạn log console tương ứng** và ghi rõ **số thứ tự packet (`No.`)** khớp với file `.pcapng` trong `Package/`.
3. **Đặt tên file ảnh khoa học:** Lưu theo quy ước `docs/screenshots/part<N>/exp<X>_<mo_ta_ngan>.png` (ví dụ: `exp1_udp_query_flags.png`, `exp9_retrans_tsecr.png`, `exp11_ttl_star_filter.png`).

### 4.2. Phân công nhánh Git & quy ước commit

| Thành viên | Nhánh Git cố định | Phần phụ trách (Barem) | Đầu ra chính |
| :--- | :--- | :--- | :--- |
| **Thành viên 1** | `part1-dns` | **Part 1 — DNS UDP vs. TCP** (`36đ`) | `Package/dns_udp_tcp.pcapng`, `docs/console_logs/`, `docs/screenshots/part1/`, nội dung Exp. 1–5 |
| **Thành viên 2** | `part2-smtp` | **Part 2 — SMTP Analysis** (`27đ`) + **Chủ trì Biên tập PDF** (`10đ` cùng TV3) | `docs/screenshots/part2/`, nội dung Exp. 6–9, tổng hợp & dàn trang `docs/report/*.pdf` |
| **Thành viên 3** | `part3-traceroute` | **Part 3 — Traceroute** (`27đ`) + **Chủ trì QA & Đóng gói ZIP** (`10đ` cùng TV2) | `Package/traceroute.pcapng`, `docs/console_logs/`, `docs/screenshots/part3/`, nội dung Exp. 10–13, kiểm tra chéo & nén `.zip` |

> [!WARNING]
> **Quy ước làm việc trên Git:**
> - Không đẩy thẳng bài nháp chưa kiểm tra vào nhánh `main`. Mỗi thành viên làm việc trên nhánh riêng (`part1-dns`, `part2-smtp`, `part3-traceroute`) và viết trên file khung nháp riêng (`docs/report/part1_draft.md`, `part2_draft.md`, `part3_draft.md`) để tránh xung đột Git (merge conflict); sau khi chốt file `.pcapng` và ảnh đã khoanh đỏ mới tạo Pull Request / merge về `main`.
> - Không commit file tạm Office (`~$*.docx`), file rác hệ điều hành hay file nén nháp (đã được chặn sẵn trong `.gitignore`).

---

<a id="check-tool"></a>
## 5. 🤖 Chạy Nhanh Công Cụ Kiểm Tra Tự Động (`scripts/check_submission.py`)

Nhóm trang bị sẵn script [`scripts/check_submission.py`](scripts/check_submission.py) (sử dụng `tshark` ở chế độ chỉ đọc) để tự động đối chiếu thông số gói tin và kiểm định cấu trúc gói nộp Moodle:

1. **Soi thông số đối chiếu của file `.pcapng` (không làm thay đổi file gốc):**
   ```bash
   python scripts/check_submission.py inspect <duong_dan_file.pcapng>
   # Ví dụ:
   python scripts/check_submission.py inspect Package/dns_udp_tcp.pcapng
   python scripts/check_submission.py inspect Package/traceroute.pcapng
   python scripts/check_submission.py inspect smtp-2026.pcapng
   ```
   *(Hiển thị nhanh tổng số gói, các cờ/lệnh trọng yếu, `No.` đối chiếu... để rà soát trước khi chụp ảnh và viết báo cáo.)*

2. **Kiểm tra tự động gói nén trước khi nộp Moodle:**
   ```bash
   python scripts/check_submission.py verify-zip StudentID1_StudentID2_StudentID3.zip
   ```
   *(Tự động kiểm tra tên file `.zip`, thư mục gốc duy nhất bên trong, kiểm tra thư mục `Package/` chỉ chứa đúng `dns_udp_tcp.pcapng` và `traceroute.pcapng` — không chứa `smtp-2026.pcapng`, `.gitkeep` hay file rác — và sự tồn tại của file báo cáo `.pdf`.)*

---

## 6. 📚 Tài Liệu Điều Phối & Khung Nháp Nội Bộ

- 📋 **Lộ trình 4 giai đoạn, Checklist 13 Experiments & 12 câu hỏi vấn đáp:** [docs/TODO_LIST.md](docs/TODO_LIST.md)
- 📊 **Bảng tiến độ Excel 5 Sheet (kèm lưu ý & câu hỏi vấn đáp):** [docs/KeHoach_DoAn_Wireshark.xlsx](docs/KeHoach_DoAn_Wireshark.xlsx)
- 📝 **Khung nháp trả lời chi tiết độc lập:** [part1_draft.md](docs/report/part1_draft.md) · [part2_draft.md](docs/report/part2_draft.md) · [part3_draft.md](docs/report/part3_draft.md)
