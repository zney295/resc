# Bốn nâng cấp phục hồi dữ liệu và kết quả kiểm thử

> Báo cáo này ghi nhận mốc triển khai trước. Xem [bản cập nhật về USN, EXT4,
> exFAT đã xóa, luồng NTFS và video](advanced-recovery.vi.md) cho phạm vi hiện tại.

Ngày 17-12-2026, bản dựng Rust release trên Windows. Danh sách `tools/list`
trả về 18 công cụ, với 8 loại tác vụ nền và 4 chế độ xuất. Xem
[hướng dẫn chạy CLI](../recovery-guide.vi.md), [giới hạn của engine](../engine-capabilities.md)
và [đánh giá trước nâng cấp](engine-review.vi.md).

## Chọn cách đọc kết quả

| Tình huống | Cách xử lý | Bằng chứng cần xem |
| --- | --- | --- |
| Còn cây thư mục exFAT | `extract-tree` ở đúng LBA đầu volume | `backup_boot`, `filesystem_evidence`, các dải nguồn và `logical_zero_tail` |
| Tệp NTFS bị xóa | `scan --kind NTFS_DELETED_SCAN`, chọn cùng cặp record và sequence để `recover-ntfs` | `allocation_state`, `extractable`, kết quả kiểm tra lại lúc xuất và nội dung sau xuất |
| Ảnh có vùng chưa đọc | Thêm `--acquisition-manifest` hoặc `--acquisition-map` vào **lệnh xuất** | `acquisition.unresolved_ranges` trong manifest từng tệp và tổng byte chưa biết của tác vụ |
| MP4/MOV nằm ở nhiều vị trí trên ảnh | Cung cấp dải byte theo thứ tự tệp, dùng `--require-video-samples`, sau đó `verify-media --decode` | `sample_extents_verified`, số track và mẫu đã xét, SHA-256 và `decode_passed` |

Một tệp có thể qua kiểm tra cấu trúc nhưng vẫn chứa vùng chưa đọc. Khi có
map, hãy kiểm tra `partial` ngay cả khi trình giải mã mở được tệp. Giữ lại
ảnh gốc, map, manifest và thư mục phiên. Dùng thư mục xuất riêng, mới.

## 1. Cây tệp exFAT đang được cấp phát

[Trình đọc exFAT](../../crates/mcp-server/src/exfat.rs) kiểm tra chữ ký và
checksum từng vùng boot, biên phân vùng, FAT và vùng chứa cluster. Nếu hai
bản boot hợp lệ mâu thuẫn về hình học hoặc số sê-ri, engine dừng. Khi chỉ
còn bản dự phòng, engine hỗ trợ volume có một FAT. Với hai FAT, cần cờ
chọn FAT đang hoạt động từ bản chính.

Trước khi ghi tệp, engine kiểm tra chuỗi FAT hoặc dải liên tục
`NoFatChain`, bitmap cấp phát, checksum bộ mục thư mục và hàm băm tên
theo bảng viết hoa của volume. Engine từ chối chuỗi vòng, cluster dùng
chung và dải vượt biên. Theo [đặc tả exFAT của Microsoft, mục 3–7](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification),
phần sau `ValidDataLength` đến `DataLength` phải đọc ra số 0. Engine tách
phần đó khỏi byte lấy từ ảnh và ghi rõ trong manifest.

**Đã thử** trên sector 512 và 4096 byte, một và hai FAT, hỏng hoặc mất
boot chính, tệp rỗng, thư mục con, tệp phân mảnh và dải liên tục có liên kết
FAT cũ. Tệp 88 byte chỉ có 11 byte hợp lệ xuất đúng 11 byte và 77 byte 0.
Các ca sai checksum, sai tên, bitmap đánh dấu trống, chuỗi ngắn, vòng,
cluster hỏng, cấp phát chồng và boot mâu thuẫn đều bị chặn.

**Giới hạn** gồm 128 MiB metadata, 4.194.304 cluster được tham chiếu,
10.000 mục, độ sâu 64 và tổng 8 GiB mỗi cây. Không hỗ trợ lấy lại mục
exFAT đã xóa hoặc dựng cây khi mất cả hai vùng boot hợp lệ.

## 2. Tệp NTFS đã xóa

[Trình đọc MFT](../../crates/mcp-server/src/ntfs_deleted.rs) lần theo
các đoạn vật lý của `$Mft`, kiểm danh tính bản ghi cơ sở NTFS 3.1, dấu
kiểm tra cuối mỗi khối 512 byte và vị trí thuộc tính. Cách đọc dựa trên
[tổ chức MFT](https://learn.microsoft.com/en-us/windows/win32/devnotes/master-file-table),
[đầu bản ghi FILE](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header)
và [đầu thuộc tính NTFS](https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header)
của Microsoft.

Engine kiểm tra bitmap của MFT và bitmap cluster. Khi xuất, nó đọc lại
record, sequence và trạng thái cấp phát. Dữ liệu nằm trong record được khôi
phục cả các byte nằm trong mảng Update Sequence Array. Với dữ liệu ở ngoài
record, engine giải mã độ lệch cluster có dấu và cắt đúng độ dài tệp.

**Đã thử** MFT nằm trên hai dải, dữ liệu trong record đi qua dấu cuối
khối, tệp ngoài record đi ngược từ cluster 30 về 20, phân trang và tái
cấp phát một cluster trong overlay sau khi quét. Ca tái cấp phát bị chặn
khi xuất. Các ca sequence sai, record đang dùng, record rách, bitmap mâu
thuẫn, dải chồng hoặc vượt volume và luồng không hỗ trợ cũng bị từ chối.

**Giới hạn** của mỗi lượt là 1–65.536 record, mặc định 4.096 từ record
16, tối đa 256 MiB bản ghi. Bitmap MFT tối đa 16 MiB, bitmap volume
64 MiB, tệp 8 GiB. Chỉ xuất luồng dữ liệu chính được hỗ trợ. Chưa phục hồi
journal, attribute list, luồng phụ, dữ liệu nén, sparse, chưa khởi tạo hoặc
mã hóa. Cluster đang trống có thể từng bị ghi đè. Vì thế
`content_verified` vẫn là `false` khi tìm được ứng viên.

## 3. Vùng chưa đọc trong từng tệp

[Trình đọc map](../../crates/mcp-server/src/acquisition.rs) dùng trạng thái
khối theo [GNU ddrescue Manual, mục 8, bản lưu](https://lira.epac.to/DOCS/gddrescue/html/Mapfile-structure.html).
Chỉ `+` được tính là đã đọc. Engine giao từng đoạn nguồn với các đoạn
`?`, `*`, `/`, `-` rồi quy đổi vị trí sang byte trong tệp đầu ra. Map
phải phủ liên tục từ byte 0 đến hết ảnh, đúng thứ tự và tối đa 64 MiB.

**Đã thử** xuất 19 byte đảo thứ tự, trong đó có 13 byte chưa biết ở bốn
trạng thái. Tác vụ báo `partial`, CLI trả mã 2 và chỉ tính 6 byte đã lấy.
Trên ảnh 4Kn, một khoảng thiếu 7 byte qua ranh giới sector thành hai đoạn
ở đầu và cuối tệp sau khi đảo thứ tự. Các ca khác gồm tạo rồi đọc lại map
của bản sao native, map bị sửa sau khi chốt hash, map thiếu hoặc chồng,
manifest sai vị trí nguồn và vùng thiếu rơi vào bitmap hoặc dữ liệu tệp.

**Giới hạn** của map rời là chưa xác nhận nó thuộc ảnh nào. Khi có
`sealed.json` hoặc `received.json`, [CLI](../../scripts/recovery.py) so
kích thước và SHA-256 của cả ảnh và map. Phạm vi báo cáo là byte lấy từ
nguồn. Hai đường xuất exFAT và NTFS đã xóa kiểm thêm metadata thiết yếu
và dừng nếu vùng đó chưa đọc được. Kiểm toán manifest bằng
[`verify-artifact`](../../scripts/evidence_audit.py) kiểm hash đầu ra và
tính nhất quán của các dải đã khai báo. Lệnh này không tự đọc lại map gốc.

## 4. Kiểm tra từng mẫu MP4/MOV

[Bộ kiểm tra bảng mẫu](../../crates/disk-parsers/src/iso_bmff/samples.rs)
ghép thông tin của từng track từ [sample-to-chunk](https://developer.apple.com/documentation/quicktime-file-format/sample-to-chunk_atom),
[kích thước mẫu](https://developer.apple.com/documentation/quicktime-file-format/sample_size_atom)
và [vị trí chunk](https://developer.apple.com/documentation/quicktime-file-format/chunk_offset_atom).
Engine hỗ trợ `stsc`, `stsz`, `stz2` 4/8/16 bit, `stco`, `co64`, kiểm
số mẫu trong `stts` và thứ tự, chỉ số trong `stss` khi có. Mỗi mẫu phải
nằm trọn trong payload của một `mdat`. Các chunk trong cùng track không
được chồng lấn.

**Đã thử** tệp nhiều track và nhiều `mdat`, bảng kích thước cố định hoặc
biến đổi, thiếu hay trùng bảng, số mẫu sai và vượt giới hạn. Ca chunk bắt
đầu đúng nhưng mẫu cuối vượt `mdat` trả `SAMPLE_EXTENT_OUTSIDE_MDAT`
tại track 1, chunk 2, mẫu 3. Chế độ nghiêm ngặt từ chối xuất khi chỉ có
bảng offset hoặc gặp `moof`.

FFmpeg tạo riêng một MP4 và một MOV dài một giây, mỗi tệp có hình MPEG-4
và tiếng AAC. Bài thử cắt trong `mdat`, đặt hai phần theo thứ tự ngược
trên ảnh, cung cấp kế hoạch ghép đúng rồi kiểm tra cả hai track. Cả hai
tệp xuất có SHA-256 trùng bản gốc và đều giải mã hết bằng FFmpeg.

**Giới hạn** gồm 1.048.576 mẫu, 65.536 vị trí chunk, 16 MiB bảng mẫu,
4.096 box và độ sâu 12. Chế độ tương thích có thể trả
`STRUCTURE_CONSISTENT` khi chỉ có offset. Cần xem `sample_extents_verified`.
Engine chưa tự suy ra thứ tự mảnh, dựng lại `moov` hay xử lý bảng
`moof/trun` của fragmented MP4. Byte nằm đúng biên vẫn có thể sai nội dung.

## Phạm vi xác minh

| Nhóm | Kết quả trên Windows |
| --- | --- |
| Rust | 77 bài đạt. Định dạng, Clippy với cảnh báo thành lỗi và bản dựng release đều đạt |
| [Bộ kiểm thử bốn nâng cấp](../../tests/test_recovery_upgrades.py) | 16/16 đạt qua MCP release và CLI, có kiểm hash ảnh nguồn |
| Các bộ Python còn lại | 72 đạt, 15 bỏ qua theo nền tảng |
| [Kiểm thử đầu cuối](../../tests/test_e2e_recovery.py) | 16 nhóm đạt, tính riêng với các bài Python ở trên |
| Trình khởi chạy Node | Kiểm tra cú pháp và `--version` đạt, phiên bản 0.2.0 |

Trên máy thử, bản Rust GNU dùng trình liên kết đi kèm qua
`RUSTFLAGS=-C link-self-contained=yes -C linker=rust-lld`. FFmpeg 9.0.2
và ffprobe chạy từ thư mục tạm. [CI](../../.github/workflows/ci.yml) đã
bổ sung bộ kiểm thử mới và cài FFmpeg ở nhánh chạy Linux.

14 bài thu ảnh chỉ chạy trên Linux và một bài đổi tên tệp đang mở được
bỏ qua trên Windows. Chưa chạy CI từ xa, thu ảnh thực tế bằng GNU ddrescue,
xác thực SSH hay thử trên thiết bị hỏng. Toàn bộ ảnh thử đều là ảnh tổng
hợp. Các con số trên không ước tính tỷ lệ cứu dữ liệu của thiết bị thật.
