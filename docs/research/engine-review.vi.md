# resc đọc được gì và khi nào có thể tin tệp đã cứu?

> Đây là mốc đánh giá trước khi triển khai bốn nâng cấp tiếp theo. Xem
> [báo cáo cập nhật và kết quả kiểm thử](four-upgrades.vi.md) cho khả năng hiện hành.

Rà soát ngày 17-12-2026 trên Windows, từ mã nguồn `08d6fb7` và các thay đổi
trong lần rà soát này. Đã gọi `tools/list` trực tiếp trên bản Rust release 0.2.0
qua stdio và đối chiếu với mã thực thi. Danh mục có 18 công cụ, 7 loại tác vụ
nền và 3 chế độ xuất. Trong đó có 4 tên tương thích cũ và
`scan_filesystem_journals` vẫn trả `NotImplemented`. Các ca kiểm chứng dùng
ảnh tổng hợp.

**Khả năng mạnh nhất là lấy tệp NTFS/FAT còn thông tin phân bổ, hoặc xuất đúng
các đoạn byte đã biết.** Khi mất boot hay xóa nhầm, công cụ có thể tìm lại
một phần tên, vị trí hoặc cấu trúc. Số dấu vết tìm thấy và số tệp đã xuất
cần được báo cáo riêng.

## Các lớp bằng chứng

| Nguồn và mã xử lý | Dữ liệu đọc và kết quả | Giới hạn khi diễn giải |
| --- | --- | --- |
| [Thu ảnh](../../scripts/rescue.py), [đọc nguồn](../../crates/core-io/src/physical_drive.rs) | Linux Live dùng GNU ddrescue, map và ảnh đã chốt hash. Rust đọc ảnh raw hoặc thiết bị Windows chỉ đọc, theo sector 512 hoặc 4096 byte. | Bản sao native có map nhưng thiếu retry/resume. Vùng chưa đọc vẫn chưa biết dù chứa số 0. MCP chưa nhập từng vùng lỗi từ map ddrescue. Xuất trực tiếp từ thiết bị thô bị chặn. |
| [Kiểm toán ảnh](../../scripts/evidence_audit.py) | SHA-256, tỷ lệ 00/FF, vị trí có dữ liệu khác, so hai ảnh theo byte và báo phạm vi đọc. | Byte trùng nhau trong mẫu chỉ xác nhận mẫu đó. Chưa thể kết luận TRIM, lỗi NAND, dung lượng thật hay dữ liệu tồn tại sau khi cắm lại. |
| [Bố cục](../../crates/mcp-server/src/topology.rs), [boot dự phòng](../../crates/mcp-server/src/partition_recovery.rs) | Kiểm MBR, giới hạn và chồng lấn phân vùng, CRC header và bảng GPT ở hai đầu, so boot NTFS/FAT32 với bản dự phòng. | Khi mất bảng phân vùng, biên cuối ảnh có thể chỉ là giả thuyết. Cần xác nhận đúng volume trước khi áp dụng đề xuất trong overlay. |
| [Chẩn đoán Python](../../scripts/disk_header_inspector.py) | Có thể kiểm thêm checksum vùng boot exFAT và xem dấu superblock họ EXT. MCP dự phòng bằng Python chỉ công bố `inspect_disk_headers`. | Nhận diện header chưa đủ để duyệt cây tệp. Cần Rust cho phiên, WAL, tác vụ nền và xuất tệp. |
| [Cây tệp](../../crates/mcp-server/src/native_fs.rs), [manifest](../../crates/mcp-server/src/manifest.rs) | Theo metadata của tệp còn được cấp phát. Ghi tệp mới kèm SHA-256, dải byte nguồn, bản vá và lỗi đọc đã gặp liên quan. | `SUCCESS` khi kiểm thử mount đòi hỏi duyệt root và gặp tệp hợp lệ. Chưa xác minh mọi tệp. Giới hạn cây 10.000 tệp, 8 GiB tổng, sâu 64 cấp. Chưa xuất luồng NTFS nén, mã hóa, sparse, ADS hay attribute-list. |
| [Mục đã xóa](../../crates/mcp-server/src/deleted_recovery.rs) | Quét tên ngắn đã xóa tại root FAT32, kiểm bản FAT, chuỗi root, tham chiếu còn sống và tình trạng cluster. | Chỉ đề xuất dải byte khi ứng viên vừa một cluster còn trống và lượt kiểm root đầy đủ. Không biết chắc cluster còn chứa dữ liệu cũ. Chưa khôi phục tên dài, thư mục con hay bản ghi NTFS đã xóa. |
| [Metadata khi mất boot](../../crates/disk-parsers/src/metadata_anchors.rs) | Cặp mục `.` và `..` gợi ý bố cục FAT32. Bộ mục exFAT có thể cho tên, cluster đầu và chiều dài. Chỉ mục NTFS `INDX` cho tên và tham chiếu sau kiểm fixup. | Cần đối chứng bố cục FAT32. Bộ mục exFAT phải liền nhau, chưa đối chiếu bảng viết hoa và bitmap. Khối INDX phải căn sector và không quá 4 KiB. |
| [Chữ ký](../../crates/disk-parsers/src/simd_scanner.rs), [mảnh](../../crates/mcp-server/src/jobs.rs) | 15 mẫu mặc định gồm hai mẫu JPEG và các dấu PNG, PDF, ZIP, FILE, SQLite, ELF, MZ, GIF89a, BMP, 7z, RAR, ftyp, RIFF. Có thể xếp hạng mảnh theo entropy và độ tương đồng tại biên. | Chuỗi ngắn như `MZ` hoặc `FILE` dễ xuất hiện ngẫu nhiên. Điểm xếp hạng không chứng minh vị trí nối. Xuất theo byte cần biết thứ tự và chiều dài từng đoạn. |
| [Ảnh](../../crates/disk-parsers/src/content_validation.rs), [video](../../crates/disk-parsers/src/iso_bmff.rs) | Kiểm marker JPEG tới EOI, thứ tự và CRC chunk PNG tới IEND, cấu trúc box MP4/MOV và vị trí đầu chunk so với mdat. CLI có thể gọi FFmpeg để giải mã video đã xuất. | Không giải mã pixel JPEG/PNG. Chưa kiểm toàn bộ sample video hoặc dựng lại moov mất hẳn. [Thí nghiệm trước đây](deep-evidence-study.vi.md) cho thấy video ghép sai nội dung vẫn có thể giải mã được. |

## Ba thay đổi có thể kiểm chứng

1. **Chặn đọc cây tệp vượt phân vùng.** Trên ảnh NTFS có phân vùng dài 32
   sector, trước khi sửa engine báo mount thành công và xuất 126 byte từ
   sector thứ 64 tính từ đầu phân vùng. Sau sửa, cùng giới hạn cho
   `UNVERIFIED`, tác vụ xuất báo lỗi và không tạo tệp. Khi có mục MBR/GPT
   đã xác minh trùng LBA đầu, chẩn đoán, xác minh sau vá và xuất cây đều xét
   giới hạn này trong overlay hiện tại. Với VBR không có mục khớp, vẫn phải
   đối chiếu giới hạn volume độc lập. [Kiểm thử](../../tests/test_recovery_workbench.py).
2. **Tìm thêm dấu vết khi mất boot.** `triage --deep` dùng gợi ý của
   `diagnose_recovery` để thêm một lượt quét metadata nếu cần, kể cả ảnh có
   cả phân vùng đọc được và phân vùng chưa xác minh. Có thể chạy riêng
   `scan --kind METADATA_WITHOUT_VBR`. Theo [đặc tả exFAT của Microsoft, mục 6.3, 7.6 và 7.7](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification),
   checksum đúng vẫn có thể đi kèm cờ cấp phát, tên hoặc chiều dài mâu thuẫn.
   Trên 10 bộ mục có checksum đúng, kiểm thử giữ 3 ứng viên hợp lệ, gồm
   một thư mục rỗng, và loại 7 bộ mục mâu thuẫn. Đây là ca đối chứng,
   chưa đo độ chính xác trên tập ảnh thực tế.
3. **Đối chiếu cả vùng đã quét.** Trước đây `verify-artifact` kiểm danh sách
   kết quả với manifest. Tùy chọn `--scan-image` kiểm thêm SHA-256 trong
   đúng khoảng LBA đã ghi. Kiểm thử phát hiện thay đổi ở byte cuối trong
   vùng, bỏ qua thay đổi ngoài vùng và từ chối ảnh bị cắt. Manifest chưa
   có chữ ký. Hash trùng chưa xác nhận nguồn gốc thiết bị hoặc tính chính xác
   của từng ứng viên. [Kiểm thử](../../tests/test_evidence_audit.py).

## Phạm vi kiểm chứng trên Windows

| Kiểm tra | Kết quả |
| --- | --- |
| Rust stable GNU, bản release, `cargo fmt`, Clippy với `-D warnings` | Dựng và khởi động được, 77 kiểm thử Rust đạt. Node launcher báo phiên bản 0.2.0. |
| [Kiểm thử đầu cuối](../../tests/test_e2e_recovery.py) qua stdio | 16 nhóm đạt, gồm xuất NTFS/FAT, phân trang, hủy tác vụ và mở lại overlay 4 KiB. |
| 9 bộ kiểm thử Python còn lại trong [CI](../../.github/workflows/ci.yml) | 71 đạt, 16 bỏ qua. Trong đó 14 cần Linux, 1 cần FFmpeg/ffprobe và 1 kiểm đổi tên tệp đang mở không áp dụng trên Windows. |
| Ảnh GPT tổng hợp có 9 phân vùng | Phản hồi chẩn đoán khoảng 3,2 KB, báo `partitions_truncated` và giữ cả hai hướng tìm metadata và xuất cây. |

Máy thử có hai bộ MinGW trong PATH. Bộ đầu thiếu thư viện liên kết GCC,
bộ thứ hai tạo bản release lỗi lúc khởi động. Phiên kiểm thử đã dùng bộ
liên kết đi kèm Rust, không thay cấu hình hệ thống. Có thể tái lập trong
một cửa sổ PowerShell riêng khi dùng `x86_64-pc-windows-gnu`.

```powershell
$env:RUSTFLAGS = '-C link-self-contained=yes -C linker=rust-lld'
cargo build --release --workspace --locked
$env:RESC_MCP_BIN = (Resolve-Path target/release/mcp-server.exe).Path
python tests/test_recovery_workbench.py
python tests/test_evidence_audit.py
```

Chưa thử trên ổ hỏng thật, chưa chạy thu ảnh Linux, xác thực SSH hay giải
mã video trong lần rà soát này. Các con số trên chỉ mô tả bộ kiểm thử.

## Hướng cải thiện tiếp theo

1. Đối chiếu từng dải byte xuất với các khoảng chưa đọc trong map ddrescue.
   Dùng ca tệp đi qua cả vùng đã đọc và vùng thiếu để kiểm tra cảnh báo.
2. Đối chiếu mục exFAT với hình học heap, bitmap và FAT trước khi tạo kế
   hoạch xuất. Thử cả cluster đã tái sử dụng và tệp có `ValidDataLength`
   nhỏ hơn `DataLength`.
3. Kiểm thêm chiều dài và vị trí từng sample MP4/MOV. Dùng tệp có chunk
   bắt đầu trong `mdat` nhưng sample cuối vượt biên làm đối chứng âm.

Xem [cách chạy và đọc kết quả](../recovery-guide.vi.md) và
[giới hạn kỹ thuật](../engine-capabilities.md). Giữ riêng ảnh gốc, map,
thư mục phiên và các tệp đã xuất. Trạng thái tác vụ đang chạy sẽ mất khi
khởi động lại, dù WAL và danh sách kết quả đã lưu vẫn có thể đọc lại.
