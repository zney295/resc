# Phục hồi nâng cao trên ảnh đĩa

Ngày 17-12-2026. Khảo sát từ [mốc bốn nâng cấp](four-upgrades.vi.md),
đối chiếu đặc tả với mã và chạy bản Rust release qua MCP stdio, CLI
trên Windows và Linux. Danh mục [`tools/list`](../../ai-context/tool-catalog.json)
gồm 18 công cụ, 11 loại tác vụ nền và 6 chế độ xuất.
[Hướng dẫn tiếng Việt](../recovery-guide.vi.md) có ví dụ lệnh.

## Từ dấu vết đến tệp đầu ra

| Dấu vết | Cách kiểm chứng | Khi nào dừng |
| --- | --- | --- |
| exFAT còn mục đã xóa | Quét `EXFAT_DELETED_SCAN`, chọn `entry_id` đủ điều kiện, xuất `EXFAT_DELETED_EXTRACT` | Mục đã đổi, hỏng checksum, cluster đã cấp phát lại hoặc không còn chuỗi hợp lệ |
| NTFS còn nhật ký thay đổi | `scan_filesystem_journals` hoặc `NTFS_USN_SCAN`, đọc các trang hit và đối chiếu với MFT | Sự kiện đơn lẻ chưa xác nhận tệp còn dữ liệu |
| Thuộc tính NTFS đặc biệt | `NTFS_STREAM_SCAN` và `NTFS_STREAM_EXTRACT` | Record/sequence sai, bitmap mâu thuẫn, thiếu byte nguồn để biến đổi hoặc sai hash |
| EXT4 có superblock chính | Chẩn đoán, rồi `TSK_TREE_EXTRACT` trên phân vùng đã kiểm chứng | Volume cần phát lại journal, feature không hỗ trợ hoặc checksum sai |
| Biết vị trí các mảnh nhưng chưa biết thứ tự | `video_rebuild.py order` kiểm từng hoán vị trong ngân sách | Nhiều phương án phù hợp, không có phương án đạt hoặc vượt ngân sách |
| Mất `moov` nhưng còn `mdat` đơn luồng | `video_rebuild.py rebuild` rồi kiểm bảng mẫu, SHA-256 và giải mã | Thiếu cấu hình, khung hình không hoàn chỉnh, video lẫn tiếng hoặc không giải mã được |

## exFAT đã xóa

[Trình đọc](../../crates/mcp-server/src/exfat/deleted.rs) duyệt thư mục còn
được cấp phát. Với bộ mục đã tắt cờ InUse, nó chỉ bật lại các bit trên bản
sao trong bộ nhớ, tính lại checksum và đối chiếu tên với bảng viết hoa của
volume. Dải liên tục dùng NoFatChain. Tệp phân mảnh cần chuỗi FAT nguyên
vẹn. Các quy tắc này dựa trên [đặc tả exFAT, mục 6 và 7](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification).

Engine băm vị trí và byte của bộ mục để tạo `entry_id`, rồi kiểm lại khi
xuất. Chỉ nhận các cluster đều đang trống. Đuôi chưa khởi tạo được biểu
diễn bằng số 0 và ghi riêng trong manifest. Không tự bổ sung mắt xích FAT
bị mất, dò sâu vào thư mục đã xóa hoặc khẳng định nội dung chưa từng bị ghi đè.
Ngân sách mỗi lần quét là 100.000 mục chính đã xóa, 10.000 hit và
4.194.304 lần kiểm tra cluster của các ứng viên.

## NTFS

### Nhật ký thay đổi

[Trình đọc USN](../../crates/mcp-server/src/ntfs_deleted/journal.rs) tìm
`$UsnJrnl` có thư mục cha `$Extend` ở record 11. Nó kiểm cấp phát của
luồng `$J`, bỏ qua lỗ sparse và kiểm vị trí USN, kích thước, phiên bản và
tên UTF-16. Tối đa 256 MiB dữ liệu cấp phát của journal. Có thể quét tiếp
MFT bằng `next_record` khi nhận `JOURNAL_NOT_FOUND_IN_RANGE`.

Bản ghi [USN v2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2)
cho phép tách record và sequence. [USN v3](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v3)
giữ mã 128 bit. Các cờ xóa hoặc đổi tên cung cấp lịch sử. Journal có thể
đã bị cắt hoặc xoay vòng. Engine chưa đọc `$LogFile`, chưa phát lại
giao dịch và chưa diễn giải bản ghi v4.

### Sparse, LZNT1 và EFS

[Luồng đặc biệt](../../crates/mcp-server/src/ntfs_deleted/special.rs)
kiểm cả bitmap record và cluster, phân biệt tệp đang dùng với tệp đã xóa.
Dữ liệu sparse được điền 0 đúng vị trí. Bộ giải nén kiểm kích thước khối,
độ lùi và chiều dài sao chép theo [MS-XCA LZNT1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/5655f4a3-6ba4-489b-959f-e1f407c52f15).
Hỗ trợ đơn vị nén 16 cluster, tối đa 4 KiB mỗi cluster. Xuất cây tự xử lý
tối đa 256 tệp sparse hoặc LZNT1. Có thể chọn riêng từng record.

Với EFS chỉ hỗ trợ AES-256 khi có **FEK thô 32 byte của đúng tệp** và
SHA-256 bản rõ đã biết. Đối chiếu cách tính IV theo vị trí sector với
[trình đọc EFS của NTFS-3G](https://docs.rs/crate/ntfs-3g-sys/0.1.0/source/vendor/ntfs-3g/ntfsprogs/ntfsdecrypt.c).
CLI truyền đường dẫn khóa cho tiến trình con cục bộ. Không gửi khóa qua
MCP, không ghi khóa vào manifest. Nếu hash lệch, tệp không được công bố.
Chưa hỗ trợ nhập chứng chỉ PFX, tự lấy khóa, AES theo cấu hình khác,
BitLocker, ADS người dùng hoặc attribute list.

[Manifest phiên bản 2](../../crates/mcp-server/src/manifest.rs) dùng
`derived_ranges` để giữ từng đoạn COPY, ZERO, LZNT1 hoặc EFS_AES256
và các dải nguồn tương ứng. Khi có map, engine từ chối biến đổi nếu
thiếu byte đầu vào. [Bộ kiểm toán](../../scripts/evidence_audit.py)
kiểm cấu trúc dải, phần số 0 và SHA-256 đầu ra. Muốn xác nhận chính
nội dung gốc cần bằng chứng độc lập.

## EXT4

[Trình đọc](../../crates/mcp-server/src/ext4.rs) kiểm checksum CRC32C từ
superblock đến mô tả nhóm, bitmap, inode, nút extent và thư mục. Tham chiếu
[tài liệu checksum](https://docs.kernel.org/filesystems/ext4/checksums.html),
[cây extent](https://docs.kernel.org/filesystems/ext4/ifork.html) và
[mục thư mục](https://docs.kernel.org/filesystems/ext4/directory.html)
của Linux. Vùng sparse và extent chưa ghi được đọc ra số 0. Symlink và
mục đặc biệt bị bỏ qua, có đếm và báo `partial`. Các liên kết cứng hợp lệ
tới cùng một inode có thể dùng chung dữ liệu.

Giới hạn ở hệ thống tệp sạch có `filetype`, `extent`, `metadata_csum`,
block 1/2/4 KiB và thư mục tuyến tính. Chưa hỗ trợ HTree, fscrypt, inline
data, con trỏ gián tiếp kiểu cũ, khôi phục inode đã xóa hoặc sửa EXT4.
Ngân sách là 128 MiB metadata, 262.144 extent, 10.000 mục, độ sâu 64,
tổng 8 GiB mỗi cây. Việc kiểm tra superblock trong triage chỉ xác nhận
được bước đầu.

## Sắp mảnh và dựng lại video

[Công cụ video](../../scripts/video_rebuild.py) dùng vị trí, kích thước
các mảnh đã biết. Với 2–6 mảnh, thử thứ tự bằng bảng mẫu và giải mã
FFmpeg. Khi có SHA-256 gốc, thử tối đa 7 mảnh của bất kỳ loại tệp nào.
Giới hạn 256 MiB một ứng viên, tổng dung lượng nhân số hoán vị tối đa
2 GiB và tối đa 24 lần giải mã. Chỉ ghi kế hoạch khi có một đáp án.
Kế hoạch chứa hash ảnh và hash dãy byte đã sắp để phát hiện thay đổi
trước lần xuất. Một cách ghép duy nhất qua decoder vẫn có thể sai nội dung.

Với một `mdat` hoàn chỉnh chỉ chứa hình, engine đọc các JPEG liên tiếp hoặc
NAL AVC có trường độ dài 4 byte. Nếu thiếu SPS/PPS, có thể cung cấp một
video tham chiếu cùng cấu hình. Chỉ lấy thông số giải mã. Công cụ dùng
[FFmpeg](https://ffmpeg.org/ffmpeg-formats.html) để đóng gói lại không
mã hóa lại, kiểm [bảng mẫu QuickTime](https://developer.apple.com/documentation/quicktime-file-format/sample_atoms)
và giải mã hết video trước khi xuất. Bản dựng có manifest riêng. Tốc độ
khung hình do người dùng cung cấp. Chưa khôi phục âm thanh xen kẽ,
timestamp gốc, fMP4 `moof/trun`, mảnh chưa xác định ranh giới hay dữ liệu bị mất.

## Bằng chứng kiểm thử

| Bộ kiểm thử | Kết quả theo môi trường |
| --- | --- |
| Rust workspace | Windows 77 đạt, Linux 77 đạt. Các bài đặc thù nền tảng khác nhau |
| Python, tính mỗi bài một lần | 116 bài đạt khi kết hợp hai môi trường. Windows đạt 100, bỏ qua 16. Toàn bộ 16 bài đó đạt trên Linux |
| Riêng bộ nâng cao, đã nằm trong số trên | 13/13 đạt trên Linux. Windows đạt 12, bỏ qua bài cần `mkfs.ext4` |
| Đầu cuối, tính riêng | 16 nhóm đạt trên Windows và 16 nhóm đạt trên Linux |
| Kiểm tra mã | `cargo fmt`, Clippy với `-D warnings`, build release, kiểm cú pháp Node và đối chiếu `tools/list` đều đạt |

Để chạy lại, dùng [danh sách lệnh kiểm thử](../engine-capabilities.md#verification)
với Python 3.11 trở lên. Trên Windows bản GNU đã dùng
`RUSTFLAGS=-C link-self-contained=yes -C linker=rust-lld` và FFmpeg 9.0.2
trong thư mục tạm. Linux dùng Alpine 3.22 dưới WSL2, GNU ddrescue 1.29,
e2fsprogs và FFmpeg. Các bài liên quan FFmpeg cần cả ffprobe, encoder
libx264 và MJPEG. Bộ nâng cao đã được thêm vào CI. Chưa chạy CI từ xa.

[Bộ kiểm thử nâng cao](../../tests/test_advanced_recovery.py) chạy qua
MCP release và CLI. Các ca chính gồm

- **exFAT** lấy đúng tệp liên tục và tệp có hai đoạn rời. Từ chối bộ mục
  sai checksum, vòng FAT và cluster bị cấp phát lại giữa quét và xuất.
- **USN** đọc sự kiện xóa v2, đổi tên v3 sau khoảng sparse. Loại record sai
  vị trí, trường tên lỗi hoặc dữ liệu nằm ở cluster không còn cấp phát.
- **NTFS** đối chiếu từng byte của tệp sparse và LZNT1, thử cả xuất cây,
  tệp đã xóa, bitmap thay đổi, token nén sai và thiếu dữ liệu theo map.
  Ca EFS dùng vector AES-256-CBC đối chiếu độc lập bằng OpenSSL qua hai
  sector. Thử cả thiếu khóa và sai khóa. Quét thêm ảnh 32 MiB tạo bằng
  `mkntfs` và chép một tệp thường bằng `ntfscp`. Ảnh này trả đúng 0 hit
  luồng đặc biệt. Chưa thử tệp EFS từ Windows thật.
- **EXT4** tạo ảnh 32 MiB bằng `mkfs.ext4` với cả ba cỡ block, tệp rỗng,
  thư mục con và tệp sparse. Thử phân vùng lệch một sector 4Kn, vùng thiếu
  trong map, lỗi checksum superblock, mô tả nhóm, bitmap và inode.
- **Video** đảo ba mảnh, kiểm đủ sáu hoán vị, từ chối kết quả mơ hồ và
  kế hoạch bị thay đổi. Bỏ `moov` khỏi hai tệp MOV AVC và MJPEG, dựng lại
  rồi so sánh byte khung hình giải mã với bản gốc. Cả hai khớp đủ 5 khung.
  Từ chối thiếu cấu hình, box bị cắt, `moof` và đường dẫn đã có tệp.
- **Linux** chạy GNU ddrescue thật trên tệp tổng hợp, gồm resume, retry,
  chốt ảnh và giả lập lỗi đọc 512 byte. Bộ kiểm thử SSH dùng tiến trình
  mô phỏng cục bộ. Đã thử đổi tên tệp đang mở trong lúc kiểm toán.

Toàn bộ mẫu là tệp tổng hợp. Chưa kiểm chứng thiết bị hỏng thật, xác thực
SSH qua mạng, Linux Live khởi động từ USB hoặc tỷ lệ khôi phục trên dữ liệu
người dùng. Không có thao tác sửa hoặc định dạng thiết bị vật lý.
