# BT4: Báo cáo kết quả Alert & Report cho hệ thống IDS

## File trong thư mục

- `demo.pcap`: 6 gói IPv4/TCP/UDP mẫu (4 HTTP request và 2 DNS query).
- `demo.rules`: 3 rule Snort của Bài tập 3 dùng để sinh Detection Event.
- `alert-config.json`: cấu hình severity, aggregation, storage JSON Lines và report.
- `packets.jsonl`: Packet Event do pipeline tạo.
- `detections.jsonl`: Detection Event thô do Core Engine tạo.
- `alerts.jsonl`: Alert Object sau khi Alert Manager chuẩn hóa, lọc và gom nhóm.
- `report.json`: báo cáo machine-readable.
- `report.txt`: báo cáo human-readable.
- `README.md`: cách chạy lại, kết quả và đối chiếu test case.

## Mục đích

Chứng minh đường chạy của Bài tập 4:

```text
Detection Event -> Alert Manager -> Alert Repository -> Report Generator
```

Core Engine không bị sửa để quản lý cảnh báo. Alert Module nhận Detection Event,
tạo Alert Object, gom các event lặp trong cửa sổ 60 giây và lưu xuống
`alerts.jsonl`. Report Module chỉ đọc `alerts.jsonl`, không đọc lại packet.

## Cách chạy lại

Chạy từ thư mục gốc của project:

```powershell
python main.py --pcap TEST/BT4/demo.pcap --rules TEST/BT4/demo.rules --alert-config TEST/BT4/alert-config.json --reset-alert-store --output TEST/BT4/packets.jsonl --alerts-output TEST/BT4/detections.jsonl --report-json TEST/BT4/report.json --report-text TEST/BT4/report.txt --report-from 2026-11-15T00:00:00Z --report-to 2026-11-16T00:00:00Z
```

`--reset-alert-store` xóa alert cũ trước khi chạy để kết quả demo lặp lại được.

Có thể in từng alert ngắn gọn ra console bằng `--print-alerts`. Khi không cần
capture lại, Report Module đọc repository độc lập:

```powershell
python main.py --report-only --alert-config TEST/BT4/alert-config.json --report-json TEST/BT4/report.json --report-text TEST/BT4/report.txt --report-from 2026-11-15T00:00:00Z --report-to 2026-11-16T00:00:00Z
```

## Kết quả xác nhận

| Bằng chứng | Kết quả |
|---|---|
| `demo.pcap` | 4 HTTP request và 2 DNS query |
| `detections.jsonl` | 9 Detection Event |
| `alerts.jsonl` | 6 Alert Object; 3 event được aggregate vào nhóm đã có |
| Tổng alert / tổng detection | 6 alert / 9 detection sau aggregation |
| Severity | CRITICAL 2, HIGH 3, MEDIUM 1, LOW 0 |
| Top SID | `400001` (4 detection), `400002` (3), `400003` (2) |
| Top source IP | `10.0.0.5` (6 detection) |
| Top destination IP | `192.0.2.20` (7 detection) |
| Protocol | TCP 7 detection, UDP 2 detection; HTTP 7, DNS 2 |
| Timeline | 10:00 có 4 alert/7 detection; 10:01 có 2 alert/2 detection |

Ví dụ một Alert Object trong `alerts.jsonl` (`alert_id` sinh ngẫu nhiên nên sẽ khác giữa các lần chạy):

```json
{"alert_id":"A3D8C97BA59AF","timestamp":"2026-11-15T10:00:00.000000Z","first_seen":"2026-11-15T10:00:00.000000Z","last_seen":"2026-11-15T10:00:15.000000Z","count":2,"sid":400002,"rev":1,"msg":"Admin path access","priority":1,"severity":"CRITICAL","classtype":"web-attack","src_ip":"10.0.0.5","src_port":40001,"dst_ip":"192.0.2.20","dst_port":80,"protocol":"TCP","application_protocol":"HTTP","flow_id":"42c6c0cd31517ffa","packet_ids":[1,2],"status":"valid","reasons":[]}
```

Đối chiếu: hai request `GET /admin` đầu tiên cùng SID `400001`, cùng
`10.0.0.5 -> 192.0.2.20` trong cửa sổ 60 giây nên được gom thành một alert
`count = 2`; request thứ tư ở giây 75 nằm ngoài cửa sổ nên tạo alert mới.

## Cấu hình

`alert-config.json` điều khiển các tham số bắt buộc của Bài tập 4:

- `severity_mapping`: ánh xạ priority của rule sang CRITICAL/HIGH/MEDIUM/LOW.
- `default_severity`: severity khi rule không có `priority`.
- `min_severity`: ngưỡng severity tối thiểu được lưu.
- `suppressed_sids` / `filter_sids`: danh sách SID bị chặn.
- `allowed_src_ips`, `allowed_dst_ips`, `allowed_protocols`: bộ lọc bổ sung.
- `aggregation.enabled`, `aggregation.window_seconds`: bật/tắt và cửa sổ gom nhóm.
- `storage.type` (`jsonl` hoặc `sqlite`), `storage.path`: nơi lưu alert.
- `report.top_n`, `report.timeline_unit` (`hour` hoặc `minute`): cấu hình report.

`--alert-store` có thể ghi đè storage path; đuôi `.jsonl` tự chọn JSON Lines,
các đuôi khác dùng SQLite.

## Các ca kiểm thử BT4

Chạy `python -m pytest tests/test_bt4_alert_report.py -q`. Các test tự động
tương ứng với 14 test case bắt buộc:

| Test | Nội dung | Test kiểm chứng |
|---|---|---|
| TC01 | Detection Event hợp lệ | `test_tc01_valid_detection_creates_alert_object` |
| TC02 | Priority -> severity | `test_tc02_priority_maps_to_configured_severity`, `test_tc02_severity_mapping_is_configurable` |
| TC03 | Event thiếu trường | `test_tc03_missing_or_invalid_fields_do_not_crash` |
| TC04 | Filter theo severity | `test_tc04_filter_by_minimum_severity` |
| TC05 | Filter theo SID | `test_tc05_filter_by_sid` |
| TC06 | Hai event khác nhau | `test_tc06_two_different_events_create_two_alerts` |
| TC07 | Event lặp trong cửa sổ | `test_tc07_repeated_event_inside_window_is_aggregated` |
| TC08 | Event ngoài cửa sổ | `test_tc08_event_outside_window_starts_new_group`, `test_tc08_aggregation_can_be_disabled` |
| TC09 | Repository | `test_tc09_repository_persists_and_reloads_all_fields` (SQLite + JSONL) |
| TC10 | Query | `test_tc10_query_by_time_and_other_criteria` |
| TC11 | Severity statistics | `test_tc11_severity_statistics` |
| TC12 | Top SID/IP | `test_tc12_top_sid_and_ip_ranking` |
| TC13 | Protocol/time statistics | `test_tc13_protocol_and_time_statistics` |
| TC14 | Report output | `test_tc14_report_outputs_are_consistent`, `test_tc14_empty_report_is_valid`, `test_cli_integrates_alerts_and_report` |

Ngoài ra `test_cli_integrates_alerts_and_report` kiểm tra tích hợp CLI từ PCAP
đến Alert Repository và report, sau đó chạy lại bằng `--report-only`.
